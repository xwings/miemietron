//! WebSocket as a transport, and what `v2ray-http-upgrade` makes of it: the
//! upgrade alone, with a plain stream after it.
//!
//! mihomo compat: transport/vmess/websocket.go.

use std::future::{poll_fn, Future};
use std::io;
use std::mem;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll, Wake, Waker};
use std::time::Duration;

use anyhow::{Context as _, Result};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use bytes::{Buf, Bytes};
use futures_util::task::AtomicWaker;
use futures_util::{Sink, Stream};
use http::{HeaderName, HeaderValue};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf,
};
use tokio_tungstenite::tungstenite::error::{Error, ProtocolError};
use tokio_tungstenite::tungstenite::protocol::{Message, Role, WebSocketConfig};
use tokio_tungstenite::WebSocketStream;

use crate::config::proxy::WsOpts;

/// The most a server may say before the upgrade.
const MAX_ANSWER: usize = 64 * 1024;
/// How long an upgrade may take that goes with the first data. Any other is
/// part of a dial, which has a limit.
const UPGRADE_TIMEOUT: Duration = Duration::from_secs(5);
/// What is buffered of the frames each way. The crate would take 128 KiB for
/// every connection.
const FRAME_BUFFER: usize = 16 * 1024;

/// What to ask a server for.
#[derive(Debug, Clone)]
pub struct WsOptions {
    host: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    /// How much of the first data goes with the request.
    max_early_data: usize,
    /// The header that takes it, or else the end of the path.
    early_data_header: Option<String>,
    /// No WebSocket follows the upgrade.
    is_plain: bool,
    /// ... which the first data does not wait for.
    is_fast: bool,
}

impl WsOptions {
    /// The `ws-opts` of a node. `host` is named unless one of the headers does.
    pub fn new(host: &str, opts: &WsOpts) -> Result<Self> {
        let path = opts.path.as_deref().unwrap_or_default();
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let header_name = opts.early_data_header_name.clone();
        let mut options = Self {
            host: host.to_string(),
            path: escaped(&format!("/{}", path.strip_prefix('/').unwrap_or(path))),
            query: String::new(),
            headers: Vec::new(),
            max_early_data: opts.max_early_data.unwrap_or(0) as usize,
            early_data_header: header_name.filter(|name| !name.is_empty()),
            is_plain: opts.v2ray_http_upgrade.unwrap_or(false),
            is_fast: opts.v2ray_http_upgrade_fast_open.unwrap_or(false),
        };
        // `?ed=2048` is how a link asks for early data.
        for pair in query.split('&').filter(|pair| !pair.is_empty()) {
            if let Some(Ok(length)) = pair.strip_prefix("ed=").map(str::parse) {
                options.max_early_data = length;
                options.early_data_header = Some("Sec-WebSocket-Protocol".to_string());
                continue;
            }
            options
                .query
                .push(if options.query.is_empty() { '?' } else { '&' });
            options.query += &escaped(pair);
        }
        for (name, value) in &opts.headers {
            HeaderValue::from_str(value).with_context(|| format!("ws-opts header {name}"))?;
            if !name.eq_ignore_ascii_case("host") {
                options.headers.push((name.clone(), value.clone()));
            } else if !value.is_empty() {
                options.host = value.clone();
            }
        }
        for (name, _) in &options.headers {
            HeaderName::try_from(name).with_context(|| format!("ws-opts header {name}"))?;
        }
        Ok(options)
    }

    /// The `Host` of the request.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The request for an upgrade, with `early` in it.
    pub(crate) fn request(&self, early: &[u8]) -> Vec<u8> {
        let early = URL_SAFE_NO_PAD.encode(early);
        let key = STANDARD.encode(rand::random::<[u8; 16]>());
        let mut headers = vec![("Connection", "Upgrade"), ("Upgrade", "websocket")];
        if !self.is_plain {
            headers.push(("Sec-WebSocket-Version", "13"));
            headers.push(("Sec-WebSocket-Key", &key));
        }
        let mut suffix = "";
        match &self.early_data_header {
            Some(name) if !early.is_empty() => headers.push((name, &early)),
            _ => suffix = &early,
        }
        // Whatever the options say about one of these is overruled.
        let own = headers.len();
        for (name, value) in &self.headers {
            if !headers[..own]
                .iter()
                .any(|(taken, _)| name.eq_ignore_ascii_case(taken))
            {
                headers.push((name, value));
            }
        }
        if !headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
        {
            headers.push(("User-Agent", "Go-http-client/1.1"));
        }

        let mut request = format!(
            "GET {}{suffix}{} HTTP/1.1\r\nHost: {}\r\n",
            self.path, self.query, self.host
        );
        for (name, value) in headers {
            request.extend([name, ": ", value, "\r\n"]);
        }
        request += "\r\n";
        request.into_bytes()
    }
}

/// `text` in the characters the target of a request may have.
fn escaped(text: &str) -> String {
    let escape = |byte| match byte {
        b'!'..=b'~' => char::from(byte).to_string(),
        _ => format!("%{byte:02X}"),
    };
    text.bytes().map(escape).collect()
}

/// Ask the server on the other end of `stream` for an upgrade.
///
/// With early data nothing is sent yet: the request takes along what is
/// written first.
pub async fn wrap_ws<S>(stream: S, options: &WsOptions) -> Result<WsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let state = if options.max_early_data > 0 {
        State::New(stream, Box::new(options.clone()))
    } else {
        State::Open(upgrade(stream, options, &[]).await?)
    };
    let waiting = Arc::default();
    Ok(WsStream { state, waiting })
}

/// Send the request, and see to it that the server agrees.
async fn upgrade<S>(stream: S, options: &WsOptions, early: &[u8]) -> io::Result<Upgraded<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut stream = Plain {
        inner: BufReader::with_capacity(1024, stream),
        answer: Some(Vec::new()),
    };
    stream.write_all(&options.request(early)).await?;
    stream.flush().await?;
    if options.is_plain && options.is_fast {
        return Ok(Upgraded::Plain(stream));
    }
    poll_fn(|cx| stream.poll_answer(cx)).await?;
    if options.is_plain {
        return Ok(Upgraded::Plain(stream));
    }
    let config = WebSocketConfig::default()
        .read_buffer_size(FRAME_BUFFER)
        .write_buffer_size(FRAME_BUFFER);
    let socket = WebSocketStream::from_raw_socket(stream.inner, Role::Client, Some(config)).await;
    Ok(Upgraded::Frames(Frames {
        socket,
        unread: Bytes::new(),
    }))
}

/// A stream over a WebSocket or an upgraded connection.
pub struct WsStream<S> {
    state: State<S>,
    waiting: Arc<Waiting>,
}

enum State<S> {
    /// The request waits for the first data.
    New(S, Box<WsOptions>),
    Upgrading(Pin<Box<dyn Future<Output = io::Result<Upgraded<S>>> + Send>>),
    Open(Upgraded<S>),
    /// The server did not agree, or was not asked before the end.
    Refused,
}

/// Who waits for an upgrade: one task may read and another one write.
#[derive(Default)]
struct Waiting {
    reader: AtomicWaker,
    writer: AtomicWaker,
}

impl Wake for Waiting {
    fn wake(self: Arc<Self>) {
        self.reader.wake();
        self.writer.wake();
    }
}

impl<S> WsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    /// The stream after its upgrade, which [`Waiting`] is told about.
    fn poll_open(&mut self) -> Poll<io::Result<Pin<&mut Upgraded<S>>>> {
        if let State::Upgrading(upgrade) = &mut self.state {
            let waker = Waker::from(self.waiting.clone());
            let upgraded = ready!(upgrade.as_mut().poll(&mut Context::from_waker(&waker)));
            // Whoever else waits has to look again.
            waker.wake();
            self.state = State::Refused;
            self.state = State::Open(upgraded?);
        }
        match &mut self.state {
            State::Open(stream) => Poll::Ready(Ok(Pin::new(stream))),
            State::New(..) | State::Upgrading(_) => Poll::Pending,
            State::Refused => Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
        }
    }

    fn poll_open_to_write(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Pin<&mut Upgraded<S>>>> {
        if !matches!(self.state, State::Open(_)) {
            self.waiting.writer.register(cx.waker());
        }
        self.poll_open()
    }
}

impl<S> AsyncRead for WsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !matches!(this.state, State::Open(_)) {
            this.waiting.reader.register(cx.waker());
        }
        ready!(this.poll_open())?.poll_read(cx, buf)
    }
}

impl<S> AsyncWrite for WsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if matches!(this.state, State::New(..)) {
            let State::New(stream, options) = mem::replace(&mut this.state, State::Refused) else {
                unreachable!()
            };
            let early = data[..data.len().min(options.max_early_data)].to_vec();
            let length = early.len();
            this.state = State::Upgrading(Box::pin(async move {
                let upgrade = upgrade(stream, &options, &early);
                tokio::time::timeout(UPGRADE_TIMEOUT, upgrade).await?
            }));
            // It is on its way, which the next call sees to the end of.
            return match this.poll_open_to_write(cx) {
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                _ => Poll::Ready(Ok(length)),
            };
        }
        ready!(this.poll_open_to_write(cx))?.poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if matches!(this.state, State::New(..)) {
            return Poll::Ready(Ok(()));
        }
        ready!(this.poll_open_to_write(cx))?.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let State::New(stream, _) = &mut this.state {
            // Nobody asked for anything, so there is nothing to wait for.
            ready!(Pin::new(stream).poll_shutdown(cx))?;
            this.state = State::Refused;
            this.waiting.reader.wake();
            return Poll::Ready(Ok(()));
        }
        if let State::Refused = this.state {
            return Poll::Ready(Ok(()));
        }
        ready!(this.poll_open_to_write(cx))?.poll_shutdown(cx)
    }
}

/// What the connection is after an upgrade.
enum Upgraded<S> {
    Frames(Frames<S>),
    Plain(Plain<S>),
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Upgraded<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Frames(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Upgraded<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Frames(stream) => Pin::new(stream).poll_write(cx, data),
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, data),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Frames(stream) => Pin::new(stream).poll_flush(cx),
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Frames(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// The connection itself.
struct Plain<S> {
    inner: BufReader<S>,
    /// As much as there is of the answer's header, while it is waited for.
    answer: Option<Vec<u8>>,
}

impl<S: AsyncRead + Unpin> Plain<S> {
    /// Read the header of the answer, which has to grant the upgrade.
    fn poll_answer(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        const END: &[u8] = b"\r\n\r\n";
        while let Some(answer) = &mut self.answer {
            let unread = ready!(Pin::new(&mut self.inner).poll_fill_buf(cx))?;
            if unread.is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            let known = answer.len();
            answer.extend_from_slice(unread);
            // The end may be there in part from before.
            let from = known.saturating_sub(END.len() - 1);
            let end = answer[from..].windows(END.len()).position(|w| w == END);
            let Some(end) = end.map(|end| from + end + END.len()) else {
                let length = unread.len();
                self.inner.consume(length);
                if answer.len() > MAX_ANSWER {
                    return Poll::Ready(Err(io::Error::other("the answer has no end")));
                }
                continue;
            };
            self.inner.consume(end - known);
            check_answer(&answer[..end])?;
            self.answer = None;
        }
        Poll::Ready(Ok(()))
    }
}

/// See if a server agreed to an upgrade.
fn check_answer(answer: &[u8]) -> io::Result<()> {
    let answer = String::from_utf8_lossy(answer);
    let mut lines = answer.lines();
    let status = lines.next().unwrap_or_default();
    let is = |name: &str, wanted: &str| {
        let mut headers = lines.clone().filter_map(|line| line.split_once(':'));
        let value = headers.find(|(key, _)| key.eq_ignore_ascii_case(name));
        value.is_some_and(|(_, value)| value.trim().eq_ignore_ascii_case(wanted))
    };
    let code = status.split(' ').nth(1);
    if code == Some("101") && is("connection", "upgrade") && is("upgrade", "websocket") {
        return Ok(());
    }
    Err(io::Error::other(format!("unexpected answer: {status}")))
}

impl<S: AsyncRead + Unpin> AsyncRead for Plain<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_answer(cx))?;
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Plain<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// A stream in the binary frames of a WebSocket.
struct Frames<S> {
    socket: WebSocketStream<BufReader<S>>,
    /// What is left of the last message.
    unread: Bytes,
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Frames<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // A message with nothing in it is not the end of the stream.
        while this.unread.is_empty() {
            this.unread = match ready!(Pin::new(&mut this.socket).poll_next(cx)) {
                Some(Ok(Message::Binary(data))) => data,
                Some(Ok(Message::Text(text))) => text.into(),
                None | Some(Ok(Message::Close(_))) => return Poll::Ready(Ok(())),
                Some(Ok(_)) => continue,
                // A server that just hangs up ends the stream as well.
                Some(Err(Error::ConnectionClosed | Error::AlreadyClosed))
                | Some(Err(Error::Protocol(ProtocolError::ResetWithoutClosingHandshake))) => {
                    return Poll::Ready(Ok(()));
                }
                Some(Err(e)) => return Poll::Ready(Err(into_io(e))),
            };
        }
        let length = this.unread.len().min(buf.remaining());
        buf.put_slice(&this.unread[..length]);
        this.unread.advance(length);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Frames<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut socket = Pin::new(&mut self.get_mut().socket);
        ready!(socket.as_mut().poll_ready(cx)).map_err(into_io)?;
        let message = Message::Binary(Bytes::copy_from_slice(data));
        socket.start_send(message).map_err(into_io)?;
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let socket = Pin::new(&mut self.get_mut().socket);
        socket.poll_flush(cx).map_err(into_io)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let socket = Pin::new(&mut self.get_mut().socket);
        socket.poll_close(cx).map_err(into_io)
    }
}

fn into_io(error: Error) -> io::Error {
    match error {
        Error::Io(error) => error,
        error => io::Error::other(error),
    }
}

#[cfg(test)]
mod tests {
    use futures_util::{SinkExt, StreamExt};
    use tokio::io::{duplex, split, AsyncReadExt, DuplexStream};
    use tokio::time::timeout;

    use super::*;

    const AGREED: &str =
        "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n";

    fn options(yaml: &str) -> WsOptions {
        WsOptions::new("server.test", &serde_yaml::from_str(yaml).unwrap()).unwrap()
    }

    /// The lines of a request, sorted but for the first, without the key.
    fn lines(request: &[u8]) -> Vec<String> {
        let request = std::str::from_utf8(request).unwrap();
        let request = request.strip_suffix("\r\n\r\n").unwrap();
        let mut lines: Vec<_> = request
            .split("\r\n")
            .map(|line| match line.split_once(": ") {
                Some((name, value)) => format!("{}: {value}", name.to_lowercase()),
                None => line.to_string(),
            })
            .filter(|line| !line.starts_with("sec-websocket-key: "))
            .collect();
        lines[1..].sort();
        lines
    }

    /// Regression: `?ed=` stayed in the path and early data was not sent, and
    /// an HTTP upgrade was refused.
    ///
    /// Recorded from mihomo v1.19.34, whose client sent a VLESS request and
    /// `PAYLOAD-0123456789` through nodes with these options.
    #[test]
    fn requests_are_those_of_mihomo() {
        let early = |port_and_length: &[u8]| {
            let mut early = b"\0\x11\x11\x11\x11\x22\x22\x33\x33\x44\x44".to_vec();
            early.extend_from_slice(b"\x55\x55\x55\x55\x55\x55\0\x01");
            early.extend_from_slice(port_and_length);
            early.extend_from_slice(b"\x01\x01\x02\x03\x04PAYLOAD-0123456789");
            early
        };
        let socket = &["sec-websocket-version: 13"][..];
        for (yaml, sent, first, others) in [
            ("{}", vec![], "GET / HTTP/1.1", &["host: server.test"][..]),
            ("path: /a?x=1&b=2", vec![], "GET /a?x=1&b=2 HTTP/1.1", &["host: server.test"]),
            (
                "{path: noslash, headers: {Host: cdn.test, X-Test: hello}}",
                vec![],
                "GET /noslash HTTP/1.1",
                &["host: cdn.test", "x-test: hello"],
            ),
            (
                "{path: /ws?ed=2048, headers: {Host: cdn.test}}",
                early(b"\x4e\x25"),
                "GET /ws HTTP/1.1",
                &["host: cdn.test", "sec-websocket-protocol: ABEREREiIjMzRERVVVVVVVUAAU4lAQECAwRQQVlMT0FELTAxMjM0NTY3ODk"],
            ),
            (
                "{path: /ws?z=1&ed=16&a=2, headers: {Host: cdn.test}}",
                early(b""),
                "GET /ws?z=1&a=2 HTTP/1.1",
                &["host: cdn.test", "sec-websocket-protocol: ABEREREiIjMzRERVVVVVVQ"],
            ),
            (
                "{path: /ws, max-early-data: 2048, early-data-header-name: X-Early, headers: {Host: cdn.test}}",
                early(b"\x4e\x27"),
                "GET /ws HTTP/1.1",
                &["host: cdn.test", "x-early: ABEREREiIjMzRERVVVVVVVUAAU4nAQECAwRQQVlMT0FELTAxMjM0NTY3ODk"],
            ),
            (
                "{path: /ws, max-early-data: 2048, headers: {Host: cdn.test}}",
                early(b"\x4e\x28"),
                "GET /wsABEREREiIjMzRERVVVVVVVUAAU4oAQECAwRQQVlMT0FELTAxMjM0NTY3ODk HTTP/1.1",
                &["host: cdn.test"],
            ),
        ] {
            let mut wanted = [others, socket, &["connection: Upgrade", "upgrade: websocket"]].concat();
            wanted.push("user-agent: Go-http-client/1.1");
            wanted.sort();
            wanted.insert(0, first);
            let options = options(yaml);
            let sent = &sent[..sent.len().min(options.max_early_data)];
            assert_eq!(lines(&options.request(sent)), wanted, "{yaml}");
        }

        let plain = options("{path: '/sp ace/\u{fc}', v2ray-http-upgrade: true, headers: {User-Agent: mine, Upgrade: other}}");
        let wanted = [
            "GET /sp%20ace/%C3%BC HTTP/1.1",
            "connection: Upgrade",
            "host: server.test",
            "upgrade: websocket",
            "user-agent: mine",
        ];
        assert_eq!(lines(&plain.request(&[])), wanted);
    }

    #[test]
    fn a_header_cannot_add_lines() {
        for headers in ["X-Test: \"a\\r\\nInjected: b\"", "\"X\\r\\nInjected\": b"] {
            let opts = serde_yaml::from_str(&format!("headers: {{{headers}}}")).unwrap();
            let error = WsOptions::new("server.test", &opts).unwrap_err();
            assert!(error.to_string().contains("ws-opts header"), "{error}");
        }
    }

    /// The request that comes from the other end of `server`.
    async fn request(server: &mut DuplexStream) -> Vec<String> {
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(server.read_u8().await.unwrap());
        }
        lines(&request)
    }

    /// What a server has after it agreed.
    async fn socket(mut server: DuplexStream) -> WebSocketStream<DuplexStream> {
        server.write_all(AGREED.as_bytes()).await.unwrap();
        WebSocketStream::from_raw_socket(server, Role::Server, None).await
    }

    #[tokio::test]
    async fn early_data_travels_with_the_request() {
        let (client, mut server) = duplex(4096);
        let mut stream = wrap_ws(client, &options("path: /?ed=4")).await.unwrap();
        let (mut reader, mut writer) = {
            let reader = tokio::spawn(async move {
                let mut first = [0; 6];
                stream.write_all(b"earlylate").await.unwrap();
                stream.flush().await.unwrap();
                stream.read_exact(&mut first).await.unwrap();
                assert_eq!(&first, b"answer");
                split(stream)
            });
            let request = request(&mut server).await;
            let early = "sec-websocket-protocol: ZWFybA";
            assert!(request.iter().any(|line| line == early), "{request:?}");
            let mut socket = socket(server).await;
            let rest = socket.next().await.unwrap().unwrap();
            assert_eq!(rest.into_data()[..], b"ylate"[..]);
            socket.send(Message::binary("answer")).await.unwrap();
            let halves = reader.await.unwrap();
            // A server that just hangs up ends the stream.
            drop(socket);
            halves
        };
        assert_eq!(reader.read_to_end(&mut Vec::new()).await.unwrap(), 0);
        let _ = writer.shutdown().await;
    }

    /// Regression: the reader was not told when the upgrade was done.
    #[tokio::test]
    async fn the_writer_may_finish_the_upgrade() {
        let (client, mut server) = duplex(4096);
        let stream = wrap_ws(client, &options("path: /?ed=4")).await.unwrap();
        let (mut reader, mut writer) = split(stream);
        writer.write_all(b"earl").await.unwrap();
        request(&mut server).await;
        // Both wait for the answer, and it is the writer that gets it, along
        // with the first message.
        let reader = tokio::spawn(async move { reader.read_u8().await.unwrap() });
        tokio::task::yield_now().await;
        let writer = tokio::spawn(async move { writer.write_all(b"y").await.unwrap() });
        tokio::task::yield_now().await;
        let answer = [AGREED.as_bytes(), b"\x82\x01!"].concat();
        server.write_all(&answer).await.unwrap();
        writer.await.unwrap();
        let first = timeout(Duration::from_secs(5), reader).await;
        assert_eq!(first.expect("nobody woke the reader").unwrap(), b'!');

        // Here the upgrade is done before there is an answer to wake anyone.
        let fast =
            "{path: /?ed=2048, v2ray-http-upgrade: true, v2ray-http-upgrade-fast-open: true}";
        let (client, mut server) = duplex(4096);
        let (mut reader, mut writer) = split(wrap_ws(client, &options(fast)).await.unwrap());
        let reader = tokio::spawn(async move { reader.read_u8().await.unwrap() });
        tokio::task::yield_now().await;
        writer.write_all(b"question").await.unwrap();
        server.write_all(AGREED.as_bytes()).await.unwrap();
        server.write_all(b"!").await.unwrap();
        let first = timeout(Duration::from_secs(5), reader).await;
        assert_eq!(first.expect("nobody woke the reader").unwrap(), b'!');
    }

    /// One task may wait for data before another one writes the first.
    #[tokio::test]
    async fn a_reader_may_come_before_the_first_data() {
        let (client, mut server) = duplex(4096);
        let stream = wrap_ws(client, &options("path: /?ed=2048")).await.unwrap();
        let (mut reader, mut writer) = split(stream);
        let reader = tokio::spawn(async move { reader.read_u8().await.unwrap() });
        tokio::task::yield_now().await;
        writer.write_all(b"question").await.unwrap();
        request(&mut server).await;
        // All of it was in the request, and nobody writes any more.
        let mut socket = socket(server).await;
        // Regression: a message with nothing in it looked like the end.
        socket.send(Message::binary("")).await.unwrap();
        socket.send(Message::binary("!")).await.unwrap();
        let answer = timeout(Duration::from_secs(5), reader).await;
        assert_eq!(answer.expect("nobody woke the reader").unwrap(), b'!');
    }

    #[tokio::test]
    async fn a_reader_does_not_wait_for_data_that_never_comes() {
        let (client, _server) = duplex(4096);
        let stream = wrap_ws(client, &options("path: /?ed=2048")).await.unwrap();
        let (mut reader, mut writer) = split(stream);
        let reader = tokio::spawn(async move { reader.read_u8().await });
        tokio::task::yield_now().await;
        writer.shutdown().await.unwrap();
        writer.shutdown().await.unwrap();
        let answer = timeout(Duration::from_secs(5), reader).await;
        assert!(answer.expect("nobody woke the reader").unwrap().is_err());
    }

    #[tokio::test]
    async fn a_server_may_refuse() {
        for answer in [
            "HTTP/1.1 403 Forbidden\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
            "HTTP/1.1 101 Switching Protocols\r\nConnection: close\r\n\r\n",
            "",
        ] {
            let (client, mut server) = duplex(4096);
            server.write_all(answer.as_bytes()).await.unwrap();
            server.shutdown().await.unwrap();
            assert!(wrap_ws(client, &options("{}")).await.is_err(), "{answer}");

            // The same for a request that waited for data.
            let (client, mut server) = duplex(4096);
            server.write_all(answer.as_bytes()).await.unwrap();
            server.shutdown().await.unwrap();
            let early = options("path: /?ed=4");
            let mut stream = wrap_ws(client, &early).await.unwrap();
            let _ = stream.write(b"data").await;
            assert!(stream.read_u8().await.is_err(), "{answer}");
            assert!(stream.write_all(b"data").await.is_err(), "{answer}");
        }
    }

    /// mihomo compat: websocket.go streamWebsocketWithEarlyDataConn.
    #[tokio::test(start_paused = true)]
    async fn an_upgrade_with_early_data_has_a_time_limit() {
        let (client, _server) = duplex(4096);
        let early = options("path: /?ed=2048");
        let mut stream = wrap_ws(client, &early).await.unwrap();
        stream.write_all(b"question").await.unwrap();
        let answer = timeout(Duration::from_secs(6), stream.read_u8()).await;
        let error = answer.expect("there is no limit").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    /// The answer may come in any pieces, with data right behind it.
    #[tokio::test]
    async fn an_http_upgrade_leaves_a_plain_stream() {
        for is_fast in [false, true] {
            for size in [1, 5, 4096] {
                let (client, mut server) = duplex(size);
                let options = options(&format!(
                    "{{v2ray-http-upgrade: true, v2ray-http-upgrade-fast-open: {is_fast}}}"
                ));
                let serve = async {
                    request(&mut server).await;
                    let mut question = [0; 8];
                    if is_fast {
                        // It does not wait for the server to agree.
                        server.read_exact(&mut question).await.unwrap();
                    }
                    let answer = [AGREED, "hello"].concat();
                    server.write_all(answer.as_bytes()).await.unwrap();
                    if !is_fast {
                        server.read_exact(&mut question).await.unwrap();
                    }
                    assert_eq!(&question, b"question");
                    server.shutdown().await.unwrap();
                };
                let talk = async {
                    let stream = wrap_ws(client, &options).await.unwrap();
                    let (mut reader, mut writer) = split(stream);
                    let mut answer = String::new();
                    let (sent, received) = tokio::join!(
                        writer.write_all(b"question"),
                        reader.read_to_string(&mut answer)
                    );
                    (sent.unwrap(), received.unwrap());
                    assert_eq!(answer, "hello");
                };
                let both = async { tokio::join!(serve, talk) };
                timeout(Duration::from_secs(5), both)
                    .await
                    .expect("deadlock");
            }
        }
    }
}
