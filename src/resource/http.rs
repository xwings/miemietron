//! HTTP downloads of the core itself.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use axum::body::Body;
use base64::Engine;
use http::header::{HeaderValue, AUTHORIZATION, COOKIE, HOST, LOCATION, USER_AGENT};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use percent_encoding::percent_decode_str;
use tokio::task::JoinHandle;
use url::{Position, Url};

use crate::common::addr::Address;
use crate::conn::ConnectionManager;
use crate::proxy::ProxyStream;
use crate::transport::tcp::{self, ConnectOpts};
use crate::transport::tls::{wrap_tls, TlsOptions};

/// mihomo compat: net/http `Client` stops after ten.
pub const MAX_REDIRECTS: usize = 10;

/// Downloads through the core's own tunnel, so that the rules decide how the
/// core reaches a server just as they do for its clients. Without a tunnel,
/// that is before the core is up, servers are dialed directly.
///
/// mihomo compat: component/http/http.go HttpRequest with
/// listener/inner/tcp.go HandleTcp.
#[derive(Clone, Default)]
pub struct HttpClient {
    tunnel: Option<Arc<ConnectionManager>>,
}

/// What to download, and how.
pub struct Download<'a> {
    pub url: &'a str,
    /// The outbound to go through, whatever the rules say.
    pub proxy: Option<&'a str>,
    pub headers: &'a HashMap<String, Vec<String>>,
    /// The most bytes to accept; 0 for any number.
    pub size_limit: usize,
    /// For everything together.
    pub timeout: Duration,
}

enum Answer {
    Content(Vec<u8>),
    Redirect(Url),
}

/// The credentials in a URL, as the header to send them in.
pub fn basic_auth(url: &Url) -> Option<HeaderValue> {
    if url.username().is_empty() && url.password().is_none() {
        return None;
    }
    let decode = |part| percent_decode_str(part).collect::<Vec<u8>>();
    let password = decode(url.password().unwrap_or_default());
    let credentials = [&decode(url.username())[..], &password[..]].join(&b':');
    let encoded = base64::engine::general_purpose::STANDARD.encode(credentials);
    format!("Basic {encoded}").parse().ok()
}

/// A URL as logs and errors may show it.
///
/// mihomo compat: net/http client.go stripPassword.
pub fn without_password(url: &Url) -> String {
    let mut shown = url.clone();
    if url.password().is_some() {
        let _ = shown.set_password(Some("***"));
    }
    shown.into()
}

/// Where `response` sends whoever asked for `url`, if it does.
pub fn redirection<T>(response: &http::Response<T>, url: &Url) -> Result<Option<Url>> {
    let status = response.status();
    if !matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
        return Ok(None);
    }
    let location = response
        .headers()
        .get(LOCATION)
        .ok_or_else(|| anyhow!("{status} response missing Location header"))?;
    Ok(Some(url.join(location.to_str()?)?))
}

impl HttpClient {
    pub fn new(tunnel: Arc<ConnectionManager>) -> Self {
        Self {
            tunnel: Some(tunnel),
        }
    }

    /// What the downloads go through, once the core is up.
    pub fn tunnel(&self) -> Option<&Arc<ConnectionManager>> {
        self.tunnel.as_ref()
    }

    /// Download `url` with the defaults: no extra headers, no size limit.
    pub async fn get(&self, url: &str, timeout: Duration) -> Result<Vec<u8>> {
        self.download(&Download {
            url,
            proxy: None,
            headers: &HashMap::new(),
            size_limit: 0,
            timeout,
        })
        .await
    }

    /// The content at a URL. Anything but success is an error.
    pub async fn download(&self, download: &Download<'_>) -> Result<Vec<u8>> {
        tokio::time::timeout(download.timeout, self.follow(download))
            .await
            .unwrap_or_else(|_| Err(anyhow!("context deadline exceeded")))
            .with_context(|| match download.url.parse() {
                Ok(url) => format!("Get \"{}\"", without_password(&url)),
                Err(_) => format!("Get \"{}\"", download.url),
            })
    }

    async fn follow(&self, download: &Download<'_>) -> Result<Vec<u8>> {
        let origin: Url = download.url.parse()?;
        let mut url = origin.clone();
        for _ in 0..=MAX_REDIRECTS {
            // mihomo compat: net/http shouldCopyHeaderOnRedirect.
            let trusted = url.host() == origin.host();
            match self.request(&url, download, trusted).await? {
                Answer::Content(content) => return Ok(content),
                Answer::Redirect(elsewhere) => url = elsewhere,
            }
        }
        bail!("stopped after {MAX_REDIRECTS} redirects")
    }

    /// One request over a connection of its own. `trusted` is whether the
    /// server may see the credentials among the headers.
    async fn request(&self, url: &Url, download: &Download<'_>, trusted: bool) -> Result<Answer> {
        let port = url
            .port_or_known_default()
            .filter(|_| matches!(url.scheme(), "http" | "https"))
            .ok_or_else(|| anyhow!("unsupported protocol scheme {:?}", url.scheme()))?;
        let host = url
            .host_str()
            .ok_or_else(|| anyhow!("no Host in request URL"))?;
        let target = Address::of_host(host, port);

        let host = target.host();
        let (stream, carrier) = self.connect(target, download.proxy).await?;
        let answer = self.exchange(stream, url, &host, download, trusted).await;
        match (answer, carrier) {
            // A connection the tunnel could not make only looks closed from
            // here; the tunnel knows why.
            (Err(error), Some(carrier)) => {
                match tokio::time::timeout(Duration::from_millis(100), carrier).await {
                    Ok(Ok(Err(cause))) => Err(cause),
                    _ => Err(error),
                }
            }
            (answer, _) => answer,
        }
    }

    /// A connection to `target`, and the task that carries it if it goes
    /// through the tunnel.
    async fn connect(
        &self,
        target: Address,
        proxy: Option<&str>,
    ) -> Result<(Box<dyn ProxyStream>, Option<JoinHandle<Result<()>>>)> {
        if let Some(tunnel) = self.tunnel.clone() {
            let (ours, theirs) = tokio::io::duplex(64 * 1024);
            let proxy = proxy.map(str::to_string);
            let carrier =
                tokio::spawn(async move { tunnel.handle_inner(theirs, target, proxy).await });
            return Ok((Box::new(ours), Some(carrier)));
        }
        let ips: Vec<_> = tokio::net::lookup_host((target.host(), target.port()))
            .await?
            .map(|addr: SocketAddr| addr.ip())
            .collect();
        let stream = tcp::connect_any(&ips, target.port(), &ConnectOpts::default()).await?;
        Ok((Box::new(stream), None))
    }

    async fn exchange(
        &self,
        stream: Box<dyn ProxyStream>,
        url: &Url,
        host: &str,
        download: &Download<'_>,
        trusted: bool,
    ) -> Result<Answer> {
        let stream: Box<dyn ProxyStream> = if url.scheme() == "https" {
            let options = TlsOptions {
                sni: host.to_string(),
                alpn: vec!["http/1.1".to_string()],
                ..Default::default()
            };
            Box::new(wrap_tls(stream, &options).await?)
        } else {
            stream
        };

        let mut request = http::Request::get(&url[Position::BeforePath..Position::AfterQuery])
            .header(HOST, &url[Position::BeforeHost..Position::AfterPort]);
        for (name, values) in download.headers {
            let secret = name.eq_ignore_ascii_case(AUTHORIZATION.as_str())
                || name.eq_ignore_ascii_case(COOKIE.as_str());
            if trusted || !secret {
                for value in values {
                    request = request.header(name, value);
                }
            }
        }
        if let Some(headers) = request.headers_mut() {
            if !headers.contains_key(USER_AGENT) {
                headers.insert(USER_AGENT, self.user_agent().parse()?);
            }
            if let Some(credentials) = basic_auth(url) {
                headers.insert(AUTHORIZATION, credentials);
            }
        }

        let (mut sender, connection) = http1::handshake::<_, Body>(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let response = sender.send_request(request.body(Body::empty())?).await?;
        if let Some(elsewhere) = redirection(&response, url)? {
            return Ok(Answer::Redirect(elsewhere));
        }
        let status = response.status();
        if !status.is_success() {
            bail!("{status}");
        }
        let limit = match download.size_limit {
            0 => usize::MAX,
            limit => limit,
        };
        let content = axum::body::to_bytes(Body::new(response.into_body()), limit).await?;
        Ok(Answer::Content(content.into()))
    }

    /// mihomo compat: `global-ua`, whose default names the core so that a
    /// subscription server sends a config in its format.
    fn user_agent(&self) -> String {
        self.tunnel
            .as_ref()
            .and_then(|tunnel| tunnel.config().global_ua.clone())
            .unwrap_or_else(|| format!("clash.meta/v{}", crate::VERSION))
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use axum::extract::Request;
    use axum::http::request::Parts;
    use axum::http::{header::LOCATION, StatusCode};
    use parking_lot::Mutex;
    use tokio::task::JoinSet;

    /// An HTTP server on loopback that answers whatever it is asked the same.
    pub(crate) struct Server {
        addr: SocketAddr,
        shared: Arc<Shared>,
        /// Ends the server with its handle.
        _serving: JoinSet<()>,
    }

    #[derive(Default)]
    struct Shared {
        /// Status, `Location` and body.
        answer: Mutex<(u16, String, Vec<u8>)>,
        requests: Mutex<Vec<Parts>>,
    }

    impl Server {
        pub(crate) async fn start(body: impl AsRef<[u8]>) -> Self {
            let shared = Arc::new(Shared::default());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let state = shared.clone();
            let answer = move |request: Request| async move {
                state.requests.lock().push(request.into_parts().0);
                let (status, location, body) = state.answer.lock().clone();
                let status = StatusCode::from_u16(status).unwrap();
                (status, [(LOCATION, location)], body)
            };
            let mut serving = JoinSet::new();
            let app = axum::Router::new().fallback(answer);
            serving.spawn(async move { axum::serve(listener, app).await.unwrap() });
            let server = Self {
                addr,
                shared,
                _serving: serving,
            };
            server.answer(body);
            server
        }

        pub(crate) fn port(&self) -> u16 {
            self.addr.port()
        }

        pub(crate) fn url(&self, path: &str) -> String {
            format!("http://{}{path}", self.addr)
        }

        pub(crate) fn answer(&self, body: impl AsRef<[u8]>) {
            self.answer_with(200, body);
        }

        pub(crate) fn answer_with(&self, status: u16, body: impl AsRef<[u8]>) {
            *self.shared.answer.lock() = (status, String::new(), body.as_ref().to_vec());
        }

        pub(crate) fn redirect_to(&self, url: &str) {
            *self.shared.answer.lock() = (302, url.to_string(), Vec::new());
        }

        /// What was asked so far.
        pub(crate) fn requests(&self) -> Vec<Parts> {
            self.shared.requests.lock().clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::Server;
    use super::*;
    use crate::conn::test_support::manager;

    const TIMEOUT: Duration = Duration::from_secs(5);

    fn header(request: &http::request::Parts, name: &str) -> String {
        let value = request.headers.get(name);
        value
            .map_or("", |value| value.to_str().unwrap())
            .to_string()
    }

    async fn get(client: &HttpClient, url: &str) -> Result<String> {
        let content = client.get(url, TIMEOUT).await?;
        Ok(String::from_utf8(content).unwrap())
    }

    /// The error `client` fails with, its causes included.
    async fn error(client: &HttpClient, url: &str) -> String {
        format!("{:#}", client.get(url, TIMEOUT).await.unwrap_err())
    }

    #[tokio::test]
    async fn a_request_says_who_asks_for_what() {
        let server = Server::start("list").await;
        let client = HttpClient::default();
        assert_eq!(get(&client, &server.url("/a?b=c")).await.unwrap(), "list");

        let login = format!("http://user:p%40ss@localhost:{}", server.port());
        let headers = HashMap::from([(
            "X-Token".to_string(),
            vec!["1".to_string(), "2".to_string()],
        )]);
        let download = Download {
            url: &login,
            proxy: None,
            headers: &headers,
            size_limit: 0,
            timeout: TIMEOUT,
        };
        client.download(&download).await.unwrap();

        let requests = server.requests();
        assert_eq!(requests[0].uri, "/a?b=c");
        assert_eq!(
            header(&requests[0], "host"),
            format!("127.0.0.1:{}", server.port())
        );
        // mihomo compat: subscription servers choose the format by this.
        let agent = format!("clash.meta/v{}", crate::VERSION);
        assert_eq!(header(&requests[0], "user-agent"), agent);
        assert_eq!(header(&requests[0], "authorization"), "");

        assert_eq!(requests[1].uri, "/");
        assert_eq!(header(&requests[1], "authorization"), "Basic dXNlcjpwQHNz");
        let tokens: Vec<_> = requests[1].headers.get_all("x-token").iter().collect();
        assert_eq!(tokens, ["1", "2"]);
    }

    /// mihomo compat: Go's http.Client follows ten redirects, and shows
    /// credentials meant for one host to no other.
    #[tokio::test]
    async fn redirects_are_followed_without_giving_credentials_away() {
        let (first, last) = (Server::start("").await, Server::start("list").await);
        first.redirect_to(&format!("http://localhost:{}/list", last.port()));
        let headers = HashMap::from([
            ("Authorization".to_string(), vec!["secret".to_string()]),
            ("X-Token".to_string(), vec!["1".to_string()]),
        ]);
        let client = HttpClient::default();
        let url = first.url("/");
        let download = Download {
            url: &url,
            proxy: None,
            headers: &headers,
            size_limit: 0,
            timeout: TIMEOUT,
        };
        assert_eq!(client.download(&download).await.unwrap(), b"list");
        assert_eq!(header(&first.requests()[0], "authorization"), "secret");
        let request = &last.requests()[0];
        assert_eq!((&request.uri.to_string()[..]), "/list");
        assert_eq!(header(request, "authorization"), "");
        assert_eq!(header(request, "x-token"), "1");

        first.redirect_to("/again");
        let error = error(&client, &url).await;
        assert!(error.ends_with("stopped after 10 redirects"), "{error}");
        assert_eq!(first.requests().len(), 1 + 11);
    }

    #[tokio::test]
    async fn anything_but_success_is_an_error() {
        let server = Server::start("").await;
        let client = HttpClient::default();
        server.answer_with(404, "no such list");
        let url = server.url("/list");
        assert_eq!(
            error(&client, &url).await,
            format!("Get \"{url}\": 404 Not Found")
        );
        // Regression: the error, which ends up in the log and in answers of
        // the controller, had the password in it.
        let port = server.port();
        assert_eq!(
            error(&client, &format!("http://me:secret@localhost:{port}/")).await,
            format!("Get \"http://me:***@localhost:{port}/\": 404 Not Found")
        );
        for url in ["ftp://127.0.0.1/", "file:///etc/passwd", "list"] {
            assert!(client.get(url, TIMEOUT).await.is_err(), "{url}");
        }
    }

    #[tokio::test]
    async fn a_download_has_its_limits() {
        let server = Server::start("1234").await;
        let client = HttpClient::default();
        let url = server.url("/");
        for (size_limit, accepted) in [(0, true), (4, true), (3, false)] {
            let download = Download {
                url: &url,
                proxy: None,
                headers: &HashMap::new(),
                size_limit,
                timeout: TIMEOUT,
            };
            let content = client.download(&download).await;
            assert_eq!(content.is_ok(), accepted, "{size_limit}");
        }

        // A server that takes the connection and then says nothing.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", silent.local_addr().unwrap());
        let error = client.get(&url, Duration::from_millis(50)).await;
        let error = format!("{:#}", error.unwrap_err());
        assert!(error.ends_with("context deadline exceeded"), "{error}");
    }

    /// Regression: the core fetched its lists past its own rules, which is
    /// no way to reach a site that is blocked.
    ///
    /// mihomo compat: component/http/http.go dials through listener/inner.
    #[tokio::test]
    async fn the_rules_decide_how_a_download_goes() {
        let server = Server::start("list").await;
        let client = |rules: &str| {
            let yaml = format!(
                "global-ua: agent\nproxies: [{{name: node, type: direct}}]\nrules: [{rules}]\n"
            );
            async move { HttpClient::new(Arc::new(manager(&yaml).await)) }
        };
        let url = server.url("/");
        let direct = client("'IP-CIDR,127.0.0.1/32,DIRECT', 'MATCH,REJECT'").await;
        assert_eq!(get(&direct, &url).await.unwrap(), "list");
        assert_eq!(header(&server.requests()[0], "user-agent"), "agent");

        let blocked = client("'MATCH,REJECT'").await;
        assert!(get(&blocked, &url).await.is_err());
        assert_eq!(server.requests().len(), 1);

        // `proxy` outranks the rules.
        let through = |proxy: &'static str| {
            let (blocked, url) = (blocked.clone(), url.clone());
            async move {
                let download = Download {
                    url: &url,
                    proxy: Some(proxy),
                    headers: &HashMap::new(),
                    size_limit: 0,
                    timeout: TIMEOUT,
                };
                blocked.download(&download).await
            }
        };
        assert_eq!(through("node").await.unwrap(), b"list");
        let error = format!("{:#}", through("gone").await.unwrap_err());
        assert!(error.contains("'gone'"), "{error}");
    }

    /// The tunnel says why there is no connection, not just that it closed.
    #[tokio::test]
    async fn a_failed_dial_is_the_error_of_the_download() {
        let client = HttpClient::new(Arc::new(manager("rules: ['MATCH,DIRECT']").await));
        // Bound, so that no other test gets the port, but not listening.
        let unused = tokio::net::TcpSocket::new_v4().unwrap();
        unused.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let url = format!("http://{}/", unused.local_addr().unwrap());
        let error = client.get(&url, 2 * TIMEOUT).await;
        let error = format!("{:#}", error.unwrap_err());
        assert!(error.contains("refused"), "{error}");
    }
}
