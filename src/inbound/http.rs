//! HTTP proxy inbound: tunnels opened with CONNECT, and plain requests.

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{anyhow, Result};
use axum::body::Body;
use base64::Engine;
use http::header::{
    HeaderMap, HeaderName, HeaderValue, CONNECTION, HOST, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION,
    TE, UPGRADE,
};
use http::{Method, Request, Response, StatusCode, Uri, Version};
use hyper::body::{Body as _, Incoming};
use hyper::ext::ReasonPhrase;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::upgrade::{on, OnUpgrade};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use parking_lot::Mutex;
use tokio::net::TcpStream;
use tracing::{debug, info};

use crate::common::addr::Address;
use crate::conn::{ConnectionManager, Inbound, InboundType, PeekableStream};
use crate::transport::http::{server_of, HttpConnection};

/// mihomo compat: listener/http/client.go `IdleConnTimeout`.
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// Go only limits their size.
const MAX_HEADERS: usize = 1000;

/// Serve a client of the HTTP proxy, who has to log in as one of `users`, if
/// there are any.
///
/// mihomo compat: listener/http/proxy.go HandleConn. That one closes the
/// connection after a request without `Proxy-Connection: keep-alive`; here it
/// lasts as HTTP/1.1 has it, so that clients which never send the header can
/// go on using the connections to their servers.
pub async fn serve(
    stream: TcpStream,
    inbound: Inbound,
    users: &[String],
    conn_manager: Arc<ConnectionManager>,
) -> Result<()> {
    let session = Session {
        inbound,
        users,
        trusted: AtomicBool::new(false),
        conn_manager,
        servers: Mutex::default(),
        dialed: Arc::default(),
    };
    let answer = |request| async { Ok::<_, Infallible>(session.answer(request).await) };
    http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .max_headers(MAX_HEADERS)
        .auto_date_header(false)
        .serve_connection(TokioIo::new(stream), service_fn(answer))
        .with_upgrades()
        .await?;
    Ok(())
}

/// The connection of a client.
struct Session<'a> {
    inbound: Inbound,
    users: &'a [String],
    /// Set once the client has logged in, for all its further requests.
    trusted: AtomicBool,
    conn_manager: Arc<ConnectionManager>,
    /// The connections to the servers of plain requests, and for whom they
    /// were made.
    servers: Mutex<Option<(String, Client<Connector, Body>)>>,
    /// How many connections that were.
    dialed: Arc<AtomicUsize>,
}

impl Session<'_> {
    async fn answer(&self, request: Request<Incoming>) -> Response<Body> {
        let inbound = match self.log_in(request.headers()) {
            Ok(user) => Inbound {
                user,
                ..self.inbound.clone()
            },
            Err(refusal) => return refusal,
        };
        if request.method() == Method::CONNECT {
            return self.tunnel(request, inbound);
        }
        self.forward(request, inbound)
            .await
            .unwrap_or_else(only_status)
    }

    /// Who the client says it is, or the answer to one that may not go on.
    ///
    /// mihomo compat: proxy.go authenticate.
    fn log_in(&self, headers: &HeaderMap) -> Result<String, Response<Body>> {
        let encoded = headers.get(PROXY_AUTHORIZATION).and_then(basic_credentials);
        let decoded = encoded
            .and_then(|encoded| {
                let engine = base64::engine::general_purpose::STANDARD;
                String::from_utf8(engine.decode(encoded).ok()?).ok()
            })
            .unwrap_or_default();
        if self.users.is_empty() || self.users.contains(&decoded) {
            self.trusted.store(true, Ordering::Relaxed);
        }
        if self.trusted.load(Ordering::Relaxed) {
            let user = decoded.split_once(':').map_or("", |(user, _)| user);
            return Ok(user.to_string());
        }
        if encoded.is_some() {
            info!("Auth failed from {}", self.inbound);
            return Err(only_status(StatusCode::FORBIDDEN));
        }
        let mut challenge = only_status(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        let realm = HeaderValue::from_static("Basic realm=\"Proxy\"");
        challenge.headers_mut().insert(PROXY_AUTHENTICATE, realm);
        Err(challenge)
    }

    /// Hand the connection over to what the client wants to reach.
    fn tunnel(&self, request: Request<Incoming>, inbound: Inbound) -> Response<Body> {
        let Some(authority) = request.uri().authority() else {
            return only_status(StatusCode::BAD_REQUEST);
        };
        // mihomo compat: adapter/inbound/util.go parseHTTPAddr.
        let port = authority.port_u16().unwrap_or(80);
        let target = Address::of_host(authority.host(), port);
        let inbound = Inbound {
            kind: InboundType::Https,
            ..inbound
        };
        let (src, conn_manager) = (inbound.src, self.conn_manager.clone());
        tokio::spawn(async move {
            let carried = async {
                let client = on(request).await?.downcast::<TokioIo<TcpStream>>();
                let client = client.map_err(|_| anyhow!("not the connection of the client"))?;
                // Some clients do not wait for the answer to go on.
                let sent = client.read_buf.to_vec();
                let stream = PeekableStream::new(sent, client.io.into_inner());
                conn_manager.handle_tcp(inbound, target, stream).await
            };
            if let Err(error) = carried.await {
                debug!("HTTP tunnel of {src} ended: {error}");
            }
        });
        let mut response = Response::new(Body::empty());
        let reason = ReasonPhrase::from_static(b"Connection established");
        response.extensions_mut().insert(reason);
        response
    }

    /// Pass a request on to its server, and the answer back.
    async fn forward(
        &self,
        mut request: Request<Incoming>,
        inbound: Inbound,
    ) -> Result<Response<Body>, StatusCode> {
        let (uri, host) = destination(&request).ok_or(StatusCode::BAD_REQUEST)?;
        let upgrade = is_upgrade(request.headers()).then(|| on(&mut request));
        match upgrade {
            Some(_) => remove_proxy_headers(request.headers_mut()),
            None => remove_hop_by_hop_headers(request.headers_mut()),
        }
        request.headers_mut().insert(HOST, host);
        *request.uri_mut() = uri;
        *request.version_mut() = Version::HTTP_11;

        // mihomo compat: Go's http.Transport shouldRetryRequest — a server may
        // close a connection it kept just when the next request arrives. One
        // that changes nothing is then sent again.
        let (head, body) = request.into_parts();
        let is_repeatable = upgrade.is_none()
            && body.is_end_stream()
            && [Method::GET, Method::HEAD, Method::OPTIONS, Method::TRACE].contains(&head.method);
        let copy = is_repeatable.then(|| Request::from_parts(head.clone(), Body::empty()));
        let request = Request::from_parts(head, Body::new(body));

        let src = inbound.src;
        let servers = self.servers(inbound);
        let dialed = self.dialed.load(Ordering::Relaxed);
        let mut answer = servers.request(request).await;
        if let (Err(error), Some(copy)) = (&answer, copy) {
            if self.dialed.load(Ordering::Relaxed) == dialed {
                debug!("HTTP request of {src} is sent again: {error}");
                answer = servers.request(copy).await;
            }
        }
        let mut response = answer.map_err(|error| {
            let error = anyhow::Error::from(error);
            debug!("HTTP request of {src} failed: {error:#}");
            StatusCode::BAD_GATEWAY
        })?;
        match upgrade.filter(|_| response.status() == StatusCode::SWITCHING_PROTOCOLS) {
            Some(client) => {
                tokio::spawn(relay_upgraded(client, on(&mut response)));
            }
            None => remove_hop_by_hop_headers(response.headers_mut()),
        }
        Ok(response.map(Body::new))
    }

    /// The HTTP client that connects as `inbound`.
    fn servers(&self, inbound: Inbound) -> Client<Connector, Body> {
        let mut servers = self.servers.lock();
        if let Some((_, client)) = servers.as_ref().filter(|(user, _)| *user == inbound.user) {
            return client.clone();
        }
        let user = inbound.user.clone();
        let client = Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(IDLE_TIMEOUT)
            .http1_preserve_header_case(true)
            .http1_title_case_headers(true)
            // Go puts up with these.
            .http1_allow_obsolete_multiline_headers_in_responses(true)
            .http1_allow_spaces_after_header_name_in_responses(true)
            .http1_max_headers(MAX_HEADERS)
            .build(Connector {
                inbound,
                conn_manager: self.conn_manager.clone(),
                dialed: self.dialed.clone(),
            });
        *servers = Some((user, client.clone()));
        client
    }
}

fn only_status(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}

/// What follows `Basic` in a header with credentials.
///
/// mihomo compat: utils.go parseBasicProxyAuthorization.
fn basic_credentials(value: &HeaderValue) -> Option<&str> {
    let (scheme, encoded) = value.to_str().ok()?.split_once(' ')?;
    let is_basic = scheme.eq_ignore_ascii_case("Basic") && !encoded.is_empty();
    is_basic.then_some(encoded)
}

/// The URL a plain request is for, with the host its `Host` header names, and
/// that host as a header. `None` if there is no telling the server.
///
/// mihomo compat: proxy.go HandleConn, utils.go removeExtraHTTPHostPort — some
/// servers cannot do with `:80` there.
fn destination<B>(request: &Request<B>) -> Option<(Uri, HeaderValue)> {
    let url = request.uri();
    let scheme = url.scheme_str()?;
    let named = request.headers().get(HOST).filter(|host| !host.is_empty());
    let host = match named {
        Some(host) => host.to_str().ok()?.to_string(),
        None => match url.port() {
            Some(port) => format!("{}:{port}", url.host()?),
            None => url.host()?.to_string(),
        },
    };
    let host = match host.strip_suffix(":80") {
        Some(without_port) if scheme == "http" => without_port,
        _ => &host,
    };
    let uri = Uri::builder()
        .scheme(scheme)
        .authority(host)
        .path_and_query(url.path_and_query()?.clone())
        .build();
    Some((uri.ok()?, host.parse().ok()?))
}

/// mihomo compat: upgrade.go isUpgradeRequest.
fn is_upgrade(headers: &HeaderMap) -> bool {
    listed_in_connection(headers).any(|name| name == UPGRADE)
}

/// The headers `Connection` declares to be for this connection only.
fn listed_in_connection(headers: &HeaderMap) -> impl Iterator<Item = HeaderName> + '_ {
    let lists = headers.get_all(CONNECTION).iter();
    lists
        .filter_map(|list| list.to_str().ok())
        .flat_map(|list| list.split(','))
        .filter_map(|name| name.trim().parse().ok())
}

/// mihomo compat: utils.go removeProxyHeaders.
fn remove_proxy_headers(headers: &mut HeaderMap) {
    headers.remove("proxy-connection");
    headers.remove(PROXY_AUTHENTICATE);
    headers.remove(PROXY_AUTHORIZATION);
}

/// Remove what is only between the client and us, or us and the server.
/// `Transfer-Encoding` stays, which hyper takes care of on both sides.
///
/// mihomo compat: utils.go removeHopByHopHeaders.
fn remove_hop_by_hop_headers(headers: &mut HeaderMap) {
    remove_proxy_headers(headers);
    let listed: Vec<_> = listed_in_connection(headers).collect();
    for name in listed {
        headers.remove(name);
    }
    headers.remove(CONNECTION);
    headers.remove("keep-alive");
    headers.remove(TE);
    headers.remove(UPGRADE);
}

/// mihomo compat: upgrade.go handleUpgrade.
async fn relay_upgraded(client: OnUpgrade, server: OnUpgrade) {
    let relayed = async {
        let (client, server) = tokio::try_join!(client, server)?;
        let (mut client, mut server) = (TokioIo::new(client), TokioIo::new(server));
        tokio::io::copy_bidirectional(&mut client, &mut server).await?;
        anyhow::Ok(())
    };
    if let Err(error) = relayed.await {
        debug!("upgraded HTTP connection ended: {error}");
    }
}

/// Connects to servers through the core, on behalf of a client.
///
/// mihomo compat: listener/http/client.go newClient.
#[derive(Clone)]
struct Connector {
    inbound: Inbound,
    conn_manager: Arc<ConnectionManager>,
    dialed: Arc<AtomicUsize>,
}

impl tower::Service<Uri> for Connector {
    type Response = TokioIo<HttpConnection>;
    type Error = anyhow::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        self.dialed.fetch_add(1, Ordering::Relaxed);
        let (inbound, conn_manager) = (self.inbound.clone(), self.conn_manager.clone());
        Box::pin(async move {
            let (ours, theirs) = tokio::io::duplex(64 * 1024);
            let (src, target) = (inbound.src, server_of(&uri));
            tokio::spawn(async move {
                if let Err(error) = conn_manager.handle_tcp(inbound, target, theirs).await {
                    debug!("HTTP connection of {src} ended: {error}");
                }
            });
            let connection = HttpConnection::new(Box::new(ours), &uri, &["http/1.1"], false);
            Ok(TokioIo::new(connection.await?))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::start;
    use super::super::Listener;
    use super::*;
    use crate::resource::http::test_support::Server;
    use axum::body::to_bytes;
    use hyper::client::conn::http1::{handshake, SendRequest};
    use std::collections::BTreeSet;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpSocket};
    use tokio::time::timeout;

    const DIRECT: &str = "hosts: {a.test: 127.0.0.1, b.test: 127.0.0.1}\nrules: ['DOMAIN,nowhere.test,REJECT', 'MATCH,DIRECT']\n";

    /// A client with one connection to the proxy.
    struct Browser(SendRequest<Body>);

    impl Browser {
        /// DIRECT has its sockets at 127.0.0.1. A client there may get the port
        /// of one, and is then taken for the core.
        async fn connect(proxy: SocketAddr) -> Self {
            let socket = TcpSocket::new_v4().unwrap();
            socket.bind(([127, 0, 0, 2], 0).into()).unwrap();
            let stream = socket.connect(proxy).await.unwrap();
            let (requests, connection) = handshake(TokioIo::new(stream)).await.unwrap();
            tokio::spawn(connection);
            Self(requests)
        }

        /// The status and the body of the answer to a request for `url`.
        async fn get(&mut self, url: &str, headers: &[(&str, &str)]) -> (u16, String) {
            let mut request = Request::get(url);
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            let request = request.body(Body::empty()).unwrap();
            self.0.ready().await.unwrap();
            let response = self.0.send_request(request).await.unwrap();
            let status = response.status().as_u16();
            let challenged = response.headers().contains_key(PROXY_AUTHENTICATE);
            assert_eq!(challenged, status == 407);
            let body = to_bytes(Body::new(response.into_body()), 1024).await;
            (status, String::from_utf8(body.unwrap().into()).unwrap())
        }
    }

    /// Regression: after its first plain request a connection was a tunnel to
    /// the server of that request, whatever server the next ones were for.
    #[tokio::test]
    async fn every_request_goes_to_its_own_server() {
        let (a, b) = (Server::start("a").await, Server::start("b").await);
        let (proxy, manager) = start(Listener::Mixed, DIRECT).await;
        let mut browser = Browser::connect(proxy).await;
        for (name, server) in [("a", &a), ("b", &b), ("a", &a)] {
            let host = format!("{name}.test:{}", server.port());
            let headers = [
                ("Host", host.as_str()),
                ("Proxy-Connection", "keep-alive"),
                ("Proxy-Authorization", "Basic bWU6c2VjcmV0"),
                ("Connection", "X-Hop, keep-alive"),
                ("X-Hop", "1"),
                ("X-End", "1"),
            ];
            let answer = browser
                .get(&format!("http://{host}/{name}?x=y"), &headers)
                .await;
            assert_eq!(answer, (200, name.to_string()));
            let request = server.requests().pop().unwrap();
            assert_eq!(request.uri, format!("/{name}?x=y").as_str());
            let names: Vec<_> = request.headers.keys().map(|name| name.as_str()).collect();
            assert_eq!(names, ["host", "x-end"]);
            assert_eq!(request.headers[HOST], host.as_str());
        }
        // The one to the first server was used again.
        let listed = manager.snapshot().connections;
        assert_eq!(listed.len(), 2);
        assert!(listed.iter().all(|c| c.metadata.conn_type == "HTTP"));
    }

    #[tokio::test]
    async fn a_client_logs_in_once_per_connection() {
        let server = Server::start("ok").await;
        let url = server.url("/");
        // Regression: an empty entry let everyone in who had no credentials.
        let config = "authentication: ['', 'me:secret']\nrules: ['IN-USER,me,DIRECT', 'IN-USER,you,REJECT', 'MATCH,DIRECT']\n";
        let (proxy, manager) = start(Listener::Http, config).await;
        let engine = base64::engine::general_purpose::STANDARD;
        let as_user = |login: &str| format!("basic {}", engine.encode(login));
        let (me, wrong) = (as_user("me:secret"), as_user("you:secret"));

        let mut browser = Browser::connect(proxy).await;
        assert_eq!(browser.get(&url, &[]).await.0, 407);
        for (login, status) in [("Basic ???", 403), (wrong.as_str(), 403), (&me, 200)] {
            let headers = [("Proxy-Authorization", login)];
            assert_eq!(browser.get(&url, &headers).await.0, status, "{login}");
        }
        let user = |manager: &ConnectionManager| {
            let listed = manager.snapshot().connections;
            listed.iter().any(|c| c.metadata.inbound_user == "me")
        };
        assert!(user(&manager));
        assert_eq!(browser.get(&url, &[]).await.0, 200);
        // Nobody else gets the connections of the first user, or its rules.
        let headers = [("Proxy-Authorization", wrong.as_str())];
        assert_eq!(browser.get(&url, &headers).await.0, 502);
    }

    #[tokio::test]
    async fn a_request_that_leads_nowhere_does_not_end_the_connection() {
        let server = Server::start("ok").await;
        let (proxy, _manager) = start(Listener::Http, DIRECT).await;
        let mut browser = Browser::connect(proxy).await;
        // As a browser asks that takes the proxy for a web server.
        assert_eq!(browser.get("/", &[("Host", "a.test")]).await.0, 400);
        assert_eq!(browser.get("http://nowhere.test/", &[]).await.0, 502);
        assert_eq!(browser.get(&server.url("/"), &[]).await.0, 200);
    }

    /// Regression: that was a 502 for the client.
    #[tokio::test]
    async fn a_server_may_end_the_connection_that_was_kept_for_it() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", origin.local_addr().unwrap());
        let connections = Arc::new(AtomicUsize::new(0));
        let count = connections.clone();
        tokio::spawn(async move {
            // It answers one request per connection, and hangs up at the next.
            while let Ok((mut stream, _)) = origin.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                let _ = stream.read(&mut [0; 1024]).await;
                let _ = stream.write_all(answer).await;
                let _ = stream.read(&mut [0; 1024]).await;
            }
        });
        let (proxy, _manager) = start(Listener::Http, DIRECT).await;
        let mut browser = Browser::connect(proxy).await;
        for dialed in 1..=3 {
            assert_eq!(browser.get(&url, &[]).await, (200, "ok".to_string()));
            assert_eq!(connections.load(Ordering::SeqCst), dialed);
        }
        // What this one asks for may have been done already.
        let order = Request::post(&url).body(Body::from("one")).unwrap();
        browser.0.ready().await.unwrap();
        let response = browser.0.send_request(order).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(connections.load(Ordering::SeqCst), 3);
    }

    /// Regression: these answers were a 502 for the client.
    #[tokio::test]
    async fn servers_may_have_unusual_headers() {
        let request =
            |port: u16| format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\n\r\n").into_bytes();
        let many: String = (0..150).map(|n| format!("X-{n}: {n}\r\n")).collect();
        for headers in ["X-Long: one\r\n two\r\n", "X-Space : one\r\n", &many] {
            let (mut client, mut server) = through_proxy(request).await;
            let answer = format!("HTTP/1.1 200 OK\r\n{headers}Content-Length: 2\r\n\r\nok");
            server.write_all(answer.as_bytes()).await.unwrap();
            expect(&mut client, b"HTTP/1.1 200 OK\r\n").await;
        }
    }

    #[test]
    fn the_host_header_names_the_server() {
        for (url, host, expected) in [
            (
                "http://a.test/x?y=z",
                "a.test",
                Some(("http://a.test/x?y=z", "a.test")),
            ),
            (
                "http://a.test:80/",
                "a.test:80",
                Some(("http://a.test/", "a.test")),
            ),
            (
                "http://a.test:8080",
                "",
                Some(("http://a.test:8080/", "a.test:8080")),
            ),
            ("http://u:p@a.test/", "", Some(("http://a.test/", "a.test"))),
            (
                "http://[::1]:80/",
                "[::1]:80",
                Some(("http://[::1]/", "[::1]")),
            ),
            (
                "http://a.test/",
                "b.test:81",
                Some(("http://b.test:81/", "b.test:81")),
            ),
            (
                "https://a.test/",
                "a.test",
                Some(("https://a.test/", "a.test")),
            ),
            ("/x", "a.test", None),
            ("*", "a.test", None),
        ] {
            let request = Request::get(url).header(HOST, host).body(()).unwrap();
            let found = destination(&request);
            let found = found.map(|(uri, host)| (uri.to_string(), host));
            let expected = expected.map(|(uri, host)| (uri.to_string(), host.parse().unwrap()));
            assert_eq!(found, expected, "{url} {host}");
        }
    }

    /// Send `request` to the HTTP inbound in a single write. The connections
    /// of the client and of the server it is for, which follows from the port.
    async fn through_proxy(request: impl Fn(u16) -> Vec<u8>) -> (TcpStream, TcpStream) {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = origin.local_addr().unwrap().port();
        let (proxy, _manager) = start(Listener::Http, DIRECT).await;
        let mut client = TcpStream::connect(proxy).await.unwrap();
        client.write_all(&request(port)).await.unwrap();
        (client, origin.accept().await.unwrap().0)
    }

    async fn expect(stream: &mut TcpStream, expected: &[u8]) {
        let mut received = vec![0u8; expected.len()];
        timeout(Duration::from_secs(5), stream.read_exact(&mut received))
            .await
            .expect("everything arrives")
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&received),
            String::from_utf8_lossy(expected)
        );
    }

    #[tokio::test]
    async fn a_request_body_sent_with_its_headers_reaches_the_origin() {
        let request = |target: &str, port: u16| {
            let head = format!("POST {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 6000\r\nX-ID: 1\r\n\r\n");
            [head.as_bytes(), &[b'x'; 6000]].concat()
        };
        let sent = |port| request(&format!("http://127.0.0.1:{port}/upload"), port);
        let (_client, mut server) = through_proxy(sent).await;
        let port = server.local_addr().unwrap().port();
        expect(&mut server, &request("/upload", port)).await;
    }

    #[tokio::test]
    async fn tunnel_bytes_sent_with_the_connect_request_are_not_lost() {
        // mihomo compat: the uPlay client speaks HTTP/1.0.
        for version in ["1.1", "1.0"] {
            let request = |port: u16| {
                format!("CONNECT 127.0.0.1:{port} HTTP/{version}\r\n\r\nearly bytes").into_bytes()
            };
            let (mut client, mut server) = through_proxy(request).await;
            expect(&mut server, b"early bytes").await;
            server.write_all(b"late bytes").await.unwrap();
            let answer = format!("HTTP/{version} 200 Connection established\r\n\r\nlate bytes");
            expect(&mut client, answer.as_bytes()).await;
        }
    }

    #[tokio::test]
    async fn an_upgraded_connection_belongs_to_client_and_server() {
        const UPGRADE: &str = "Connection: Upgrade\r\nUpgrade: websocket\r\n";
        let request = |port: u16| {
            let url = format!("http://a.test:{port}/chat");
            format!("GET {url} HTTP/1.1\r\nHost: a.test:{port}\r\nProxy-Connection: keep-alive\r\n{UPGRADE}\r\n").into_bytes()
        };
        let (mut client, mut server) = through_proxy(request).await;
        let port = server.local_addr().unwrap().port();
        let passed_on = format!("GET /chat HTTP/1.1\r\nHost: a.test:{port}\r\n{UPGRADE}\r\n");
        let mut received = vec![0; passed_on.len()];
        server.read_exact(&mut received).await.unwrap();
        // The order of the headers does not matter.
        let lines = |head: &str| head.lines().map(str::to_string).collect::<BTreeSet<_>>();
        assert_eq!(
            lines(std::str::from_utf8(&received).unwrap()),
            lines(&passed_on)
        );
        let answer = format!("HTTP/1.1 101 Switching Protocols\r\n{UPGRADE}\r\nfrom the server");
        server.write_all(answer.as_bytes()).await.unwrap();
        expect(&mut client, answer.as_bytes()).await;
        client.write_all(b"from the client").await.unwrap();
        expect(&mut server, b"from the client").await;
    }
}
