//! DNS over HTTPS (RFC 8484).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use axum::body::{to_bytes, Body, Bytes};
use base64::Engine;
use http::header::{ACCEPT, AUTHORIZATION};
use http::{Request, StatusCode, Uri};
use hyper_util::client::legacy::{self, Client};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use parking_lot::Mutex;
use tokio::time::timeout;
use url::{Position, Url};

use super::dialer::Dialer;
use super::message::Query;
use super::upstream::DNS_TIMEOUT;
use crate::resource::http::{basic_auth, redirection, without_password, MAX_REDIRECTS};
use crate::transport::http::{server_of, HttpConnection};
use crate::transport::tcp;

/// For connecting to the server, which may go on after the query that wanted
/// the connection was given up (mihomo dns/doh.go `dialTimeout`).
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// mihomo dns/doh.go `transportDefaultIdleConnTimeout` and
/// `transportDefaultSendPingTimeout`, and Go's `PingTimeout`.
const IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const PING_AFTER: Duration = Duration::from_secs(30);
const PING_TIMEOUT: Duration = Duration::from_secs(15);

type HttpClient = Client<Connector, Body>;

pub struct DohClient {
    /// Where to send queries; the credentials in it are for the server.
    url: Url,
    skip_cert_verify: bool,
    /// The HTTP client, which keeps the connections, and the interface they
    /// go out through.
    http: Mutex<Option<(Option<String>, Arc<HttpClient>)>>,
}

impl DohClient {
    pub fn new(mut url: Url, skip_cert_verify: bool) -> Self {
        url.set_fragment(None);
        url.set_query(None);
        Self {
            url,
            skip_cert_verify,
            http: Mutex::default(),
        }
    }

    pub fn url(&self) -> &Url {
        &self.url
    }

    #[cfg(test)]
    pub fn skips_cert_verify(&self) -> bool {
        self.skip_cert_verify
    }

    pub async fn exchange(&self, dialer: &Dialer, query: &Query) -> Result<Vec<u8>> {
        // mihomo compat: dns/doh.go — "SHOULD use a DNS ID of 0 in every DNS
        // request", for the sake of HTTP caches.
        let message = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(query.with_id(0));
        let mut url = self.url.clone();
        url.set_query(Some(&format!("dns={message}")));

        let mut http = self.http(dialer);
        let ask = async {
            match get(&http, url.clone()).await {
                // mihomo compat: net/http — the server was about to close the
                // connection, and answers on another one.
                Err(e) if is_broken_connection(&e) => {
                    self.forget(&http);
                    http = self.http(dialer);
                    get(&http, url).await
                }
                response => response,
            }
        };
        let server = || without_password(&self.url);
        let error = match timeout(DNS_TIMEOUT, ask).await {
            Ok(Ok((StatusCode::OK, body))) => return Ok(body.into()),
            Ok(Ok((status, _))) => {
                let status = status.as_u16();
                anyhow!("expected status 200, got {status} from {}", server())
            }
            Ok(Err(e)) => anyhow!("requesting {}: {e:#}", server()),
            Err(elapsed) => anyhow!("requesting {}: {elapsed}", server()),
        };
        // mihomo compat: doh.go ExchangeContext — "make sure we don't use this
        // client": its connection may have died without notice.
        self.forget(&http);
        Err(error)
    }

    /// Have the next query make a new client, unless one did so already.
    fn forget(&self, http: &Arc<HttpClient>) {
        let mut current = self.http.lock();
        if matches!(&*current, Some((_, client)) if Arc::ptr_eq(client, http)) {
            *current = None;
        }
    }

    fn http(&self, dialer: &Dialer) -> Arc<HttpClient> {
        let interface = tcp::default_interface();
        let mut http = self.http.lock();
        if let Some((_, client)) = http.as_ref().filter(|(made_for, _)| *made_for == interface) {
            return client.clone();
        }
        let client = Client::builder(TokioExecutor::new())
            .timer(TokioTimer::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(IDLE_TIMEOUT)
            .http2_keep_alive_interval(PING_AFTER)
            .http2_keep_alive_timeout(PING_TIMEOUT)
            .http2_keep_alive_while_idle(true)
            .build(Connector {
                dialer: dialer.clone(),
                skip_cert_verify: self.skip_cert_verify,
            });
        let client = Arc::new(client);
        *http = Some((interface, client.clone()));
        client
    }
}

/// Whether a request failed after there was a connection.
fn is_broken_connection(error: &anyhow::Error) -> bool {
    let error = error.downcast_ref::<legacy::Error>();
    error.is_some_and(|error| !error.is_connect())
}

async fn get(http: &HttpClient, mut url: Url) -> Result<(StatusCode, Bytes)> {
    for _ in 0..=MAX_REDIRECTS {
        let response = http.request(request(&url)?).await?;
        if let Some(elsewhere) = redirection(&response, &url)? {
            url = elsewhere;
            continue;
        }
        let status = response.status();
        let body = Body::new(response.into_body());
        return Ok((status, to_bytes(body, u16::MAX.into()).await?));
    }
    bail!("stopped after {MAX_REDIRECTS} redirects")
}

fn request(url: &Url) -> http::Result<Request<Body>> {
    let server = &url[Position::BeforeHost..Position::AfterPort];
    let target = &url[Position::BeforePath..Position::AfterQuery];
    let mut request = Request::get(format!("{}://{server}{target}", url.scheme()))
        .header(ACCEPT, "application/dns-message");
    if let Some(credentials) = basic_auth(url) {
        request = request.header(AUTHORIZATION, credentials);
    }
    request.body(Body::empty())
}

/// Connects the HTTP client to the server of a URL.
#[derive(Clone)]
struct Connector {
    dialer: Dialer,
    skip_cert_verify: bool,
}

impl Connector {
    async fn connect(&self, uri: &Uri) -> Result<HttpConnection> {
        let stream = self.dialer.connect(&server_of(uri)).await?;
        HttpConnection::new(stream, uri, &["h2", "http/1.1"], self.skip_cert_verify).await
    }
}

impl tower::Service<Uri> for Connector {
    type Response = TokioIo<HttpConnection>;
    type Error = anyhow::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let this = self.clone();
        Box::pin(async move {
            let connection = timeout(DIAL_TIMEOUT, this.connect(&uri)).await??;
            Ok(TokioIo::new(connection))
        })
    }
}
