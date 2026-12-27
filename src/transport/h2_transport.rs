//! HTTP/2 for the transports that run over it, and the one that is nothing
//! else: a request whose body and answer are the two directions of a stream.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use anyhow::{Context as _, Result};
use bytes::{Buf, Bytes};
use h2::client::{ResponseFuture, SendRequest};
use h2::{RecvStream, SendStream};
use http::{Request, StatusCode};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;
use tokio::time::sleep;

/// mihomo compat: metacubex/http http2 `transportDefaultStreamFlow`, the
/// stream window Go's HTTP/2 transport announces in SETTINGS.
pub(super) const DEFAULT_STREAM_WINDOW: u32 = 4 << 20;
/// mihomo compat: metacubex/http http2 `transportDefaultConnFlow`, which Go
/// grants the connection on top of its initial 65,535-byte window.
const CONNECTION_WINDOW: u32 = (1 << 30) + 65_535;

/// Start HTTP/2 on `stream`, which a task drives from here on. Once the second value
/// is dropped it goes on for no more than a second: a server may never take the rest.
///
/// mihomo compat: transport/xhttp/client.go PacketUpWriter.Close.
pub(super) async fn handshake<S>(
    stream: S,
    stream_window: u32,
) -> Result<(SendRequest<Bytes>, oneshot::Sender<()>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // h2 charges each unread DATA frame under 256 bytes against a budget and
    // closes the connection (ENHANCE_YOUR_CALM) once it runs out. Its default,
    // half the connection window, would let tiny frames pin hundreds of MiB
    // here; Go buffers at most the stream window, so that is the budget.
    let (sender, connection) = h2::client::Builder::new()
        .enable_push(false)
        .initial_window_size(stream_window)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .data_frame_budget(stream_window as usize)
        .handshake(stream)
        .await
        .context("HTTP/2 handshake failed")?;
    let (open, is_open) = oneshot::channel();
    tokio::spawn(async move {
        let too_late = async {
            let _ = is_open.await;
            sleep(Duration::from_secs(1)).await;
        };
        tokio::select! {
            ended = connection => if let Err(error) = ended {
                tracing::debug!("HTTP/2 connection ended: {error}");
            },
            () = too_late => {}
        }
    });
    Ok((sender, open))
}

/// A request that goes on for as long as the stream is written to.
pub struct H2Stream {
    body: SendStream<Bytes>,
    pub(super) answer: Answer,
    is_closed: bool,
}

/// The body of the answer to a request, for a reader who also waits for its
/// header. If the server refuses, or the answer breaks off, that is an error and
/// no end.
pub struct Answer {
    state: AnswerState,
    /// What arrived and did not fit into the reader's buffer.
    unread: Bytes,
    /// Dropped with the stream, by which the connection learns of that.
    _open: oneshot::Sender<()>,
}

enum AnswerState {
    /// Its header is still to come. Many a server sends that with its first
    /// data, which takes ours to have.
    Awaited(ResponseFuture),
    Refused(StatusCode),
    Body(RecvStream),
}

impl Answer {
    pub(super) fn new(answer: ResponseFuture, open: oneshot::Sender<()>) -> Self {
        Self {
            state: AnswerState::Awaited(answer),
            unread: Bytes::new(),
            _open: open,
        }
    }

    /// The data that comes next, none at the end.
    pub(super) fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Bytes>> {
        loop {
            match &mut self.state {
                AnswerState::Awaited(answer) => {
                    let answer = ready!(Pin::new(answer).poll(cx)).map_err(io::Error::other)?;
                    self.state = match answer.status() {
                        status if status.is_success() => AnswerState::Body(answer.into_body()),
                        status => AnswerState::Refused(status),
                    };
                }
                AnswerState::Refused(status) => {
                    let refused = format!("the server answered HTTP {status}");
                    return Poll::Ready(Err(io::Error::other(refused)));
                }
                AnswerState::Body(body) => {
                    let data = match ready!(body.poll_data(cx)) {
                        Some(Ok(data)) if data.is_empty() => continue,
                        Some(Ok(data)) => data,
                        Some(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
                        None => return Poll::Ready(Ok(Bytes::new())),
                    };
                    let _ = body.flow_control().release_capacity(data.len());
                    return Poll::Ready(Ok(data));
                }
            }
        }
    }
}

impl AsyncRead for Answer {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.unread.is_empty() {
            this.unread = ready!(this.poll_data(cx))?;
        }
        let length = this.unread.len().min(buf.remaining());
        buf.put_slice(&this.unread[..length]);
        this.unread.advance(length);
        Poll::Ready(Ok(()))
    }
}

impl H2Stream {
    /// Send the header of `request`; the answer is waited for by the reader.
    pub(super) fn open(
        (mut sender, open): (SendRequest<Bytes>, oneshot::Sender<()>),
        request: Request<()>,
    ) -> Result<Self> {
        let (answer, body) = sender.send_request(request, false)?;
        Ok(Self {
            body,
            answer: Answer::new(answer, open),
            is_closed: false,
        })
    }

    /// How much of `length` bytes the server is ready to take, at least one.
    pub(super) fn poll_capacity(
        &mut self,
        cx: &mut Context<'_>,
        length: usize,
    ) -> Poll<io::Result<usize>> {
        if !self.is_closed {
            self.body.reserve_capacity(length);
            if let Some(capacity) = ready!(self.body.poll_capacity(cx)) {
                return Poll::Ready(capacity.map_err(io::Error::other));
            }
        }
        Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
    }

    /// Send `data`. What there is no capacity for waits until there is.
    pub(super) fn send(&mut self, data: Bytes) -> io::Result<()> {
        self.body.send_data(data, false).map_err(io::Error::other)
    }
}

impl AsyncRead for H2Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().answer).poll_read(cx, buf)
    }
}

impl AsyncWrite for H2Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let length = ready!(this.poll_capacity(cx, data.len()))?.min(data.len());
        this.send(Bytes::copy_from_slice(&data[..length]))?;
        Poll::Ready(Ok(length))
    }

    /// The connection's task sends what it is given without being asked to.
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.is_closed {
            this.is_closed = true;
            // It fails if the stream is over, which is as good.
            let _ = this.body.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

/// Establish an HTTP/2 stream over a connection (typically TLS with ALPN h2).
///
/// mihomo compat: transport/vmess/h2.go establishConn.
pub async fn connect_h2<S>(stream: S, host: &str, path: &str) -> Result<H2Stream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let request = Request::put(format!("https://{host}{path}"))
        .header("accept-encoding", "identity")
        .header("user-agent", "Go-http-client/2.0")
        .body(())
        .context("invalid h2-opts")?;
    H2Stream::open(handshake(stream, DEFAULT_STREAM_WINDOW).await?, request)
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::time::Duration;

    use http::Response;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};

    use super::*;

    /// The first request that comes from the other end of `server`, whose
    /// connection a task goes on with.
    async fn accept(
        server: DuplexStream,
    ) -> (Request<RecvStream>, h2::server::SendResponse<Bytes>) {
        let mut connection = h2::server::Builder::new()
            .max_send_buffer_size(16 << 20)
            .handshake(server)
            .await
            .unwrap();
        let first = connection.accept().await.unwrap().unwrap();
        tokio::spawn(async move { while connection.accept().await.is_some() {} });
        first
    }

    /// mihomo compat: transport/vmess/h2.go establishConn.
    #[tokio::test(start_paused = true)]
    async fn both_directions_belong_to_one_request() {
        let data: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
        let (client, server) = duplex(16 * 1024);
        let echo = async {
            let (request, mut respond) = accept(server).await;
            assert_eq!(request.method(), "PUT");
            assert_eq!(request.uri(), "https://example.com/path");
            assert_eq!(request.headers()["accept-encoding"], "identity");
            assert_eq!(request.headers()["user-agent"], "Go-http-client/2.0");
            // The answer comes late, and all that was sent with it.
            let (mut body, mut received) = (request.into_body(), Vec::new());
            while let Some(data) = body.data().await {
                let data = data.unwrap();
                received.extend_from_slice(&data);
                body.flow_control().release_capacity(data.len()).unwrap();
            }
            let mut answer = respond.send_response(Response::new(()), false).unwrap();
            answer.send_data(received.into(), true).unwrap();
        };
        let talk = async {
            let mut stream = connect_h2(client, "example.com", "/path").await.unwrap();
            // As long as somebody has it, it may be idle.
            sleep(Duration::from_secs(2)).await;
            stream.write_all(&data).await.unwrap();
            stream.shutdown().await.unwrap();
            let after_the_end = stream.write_all(b"more").await.unwrap_err();
            assert_eq!(after_the_end.kind(), io::ErrorKind::BrokenPipe);
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.unwrap();
            assert!(received == data);
        };
        let limit = Duration::from_secs(20);
        let both = tokio::time::timeout(limit, async { tokio::join!(echo, talk) });
        both.await.expect("deadlock");
    }

    /// Regression: with 64 KiB under way at the most a stream was slow over a
    /// long distance.
    #[tokio::test]
    async fn a_server_may_have_4_mib_under_way() {
        let (client, server) = duplex(16 * 1024);
        let stream = tokio::spawn(async move {
            let mut stream = connect_h2(client, "example.com", "/").await.unwrap();
            // Nothing is taken from it any more.
            assert_eq!(stream.read_u8().await.unwrap(), 0);
            stream
        });
        let (_request, mut respond) = accept(server).await;
        let mut body = respond.send_response(Response::new(()), false).unwrap();
        body.send_data(Bytes::from_static(&[0]), false).unwrap();
        let stream = stream.await.unwrap();

        // The byte it has taken is too little to tell the server about.
        let window = (4 << 20) - 1;
        body.reserve_capacity(8 << 20);
        while body.capacity() < window {
            let more = poll_fn(|cx| body.poll_capacity(cx));
            let more = tokio::time::timeout(Duration::from_secs(5), more).await;
            more.expect("the window is too small").unwrap().unwrap();
        }
        assert_eq!(body.capacity(), window);
        drop(stream);
    }

    #[tokio::test]
    async fn a_refusal_is_an_error() {
        let (client, server) = duplex(16 * 1024);
        let mut stream = connect_h2(client, "example.com", "/").await.unwrap();
        let (_request, mut respond) = accept(server).await;
        let refusal = Response::builder().status(403).body(()).unwrap();
        respond.send_response(refusal, true).unwrap();
        let error = stream.read_u8().await.unwrap_err();
        assert!(error.to_string().contains("403"), "{error}");
    }
}
