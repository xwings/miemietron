//! gRPC as the V2Ray family speaks it ("gun"): a call that streams messages
//! both ways, whose only field is a piece of the stream.
//!
//! A message is `0x00 | length (u32) | 0x0A | varint | data`: not compressed,
//! the length of what follows, the tag of field 1 (length-delimited), and the
//! length of its data.

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use anyhow::{Context as _, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::Request;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::h2_transport::{handshake, H2Stream, DEFAULT_STREAM_WINDOW};

/// The bytes of a message before the length of its data.
const HEADER: usize = 6;

/// Encode an unsigned LEB128 varint, appending to `out`. Mirrors Go's
/// `binary.PutUvarint`.
fn put_uvarint(out: &mut BytesMut, mut v: u64) {
    while v >= 0x80 {
        out.put_u8((v as u8) | 0x80);
        v >>= 7;
    }
    out.put_u8(v as u8);
}

/// A message with `data` in it.
fn message(data: &[u8]) -> Bytes {
    let mut message = BytesMut::with_capacity(HEADER + 10 + data.len());
    message.put_slice(&[0x00, 0, 0, 0, 0, 0x0A]);
    put_uvarint(&mut message, data.len() as u64);
    message.put_slice(data);
    let length = (message.len() - 5) as u32;
    message[1..5].copy_from_slice(&length.to_be_bytes());
    message.freeze()
}

/// What comes next in the messages of the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    /// So many bytes until the length of the data.
    Header(usize),
    /// The length, of whose value so many bits are known.
    Length { known: u64, bits: u32 },
    /// So many bytes of data.
    Data(u64),
}

/// Move the data that `incoming` starts with into `buf`, and leave what is
/// left for the next time.
///
/// mihomo compat: gun.go `read` — the data is passed on as it comes, not once
/// its message is there, and the length in the header is not looked at.
fn read_messages(incoming: &mut Bytes, next: &mut Next, buf: &mut ReadBuf<'_>) -> io::Result<()> {
    while !incoming.is_empty() && buf.remaining() > 0 {
        *next = match *next {
            Next::Header(left) => {
                let skipped = left.min(incoming.len());
                incoming.advance(skipped);
                match left - skipped {
                    0 => Next::Length { known: 0, bits: 0 },
                    left => Next::Header(left),
                }
            }
            Next::Length { known, bits } => {
                if bits >= u64::BITS {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid length"));
                }
                let byte = incoming.get_u8();
                let known = known | u64::from(byte & 0x7f) << bits;
                match (byte & 0x80, known) {
                    (0, 0) => Next::Header(HEADER),
                    (0, length) => Next::Data(length),
                    _ => Next::Length {
                        known,
                        bits: bits + 7,
                    },
                }
            }
            Next::Data(left) => {
                let most = incoming.len().min(buf.remaining());
                let length = usize::try_from(left).unwrap_or(usize::MAX).min(most);
                buf.put_slice(&incoming[..length]);
                incoming.advance(length);
                match left - length as u64 {
                    0 => Next::Header(HEADER),
                    left => Next::Data(left),
                }
            }
        };
    }
    Ok(())
}

/// A stream in the messages of a gRPC call.
pub struct GrpcStream {
    inner: H2Stream,
    /// What arrived and was not read yet.
    incoming: Bytes,
    next: Next,
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        loop {
            read_messages(&mut this.incoming, &mut this.next, buf)?;
            if buf.filled().len() > before || buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            this.incoming = ready!(this.inner.answer.poll_data(cx))?;
            if this.incoming.is_empty() {
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // A message goes out whole: h2 keeps what the window has no room for,
        // and takes no other before that is gone.
        ready!(this.inner.poll_capacity(cx, data.len()))?;
        this.inner.send(message(data))?;
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// The path of the call that streams, for a `grpc-service-name`.
///
/// mihomo compat: gun.go `ServiceNameToPath` — a name that starts with a slash
/// is the whole path.
pub fn call_path(service: Option<&str>) -> String {
    match service.filter(|name| !name.is_empty()) {
        Some(path) if path.starts_with('/') => path.to_string(),
        name => format!("/{}/Tun", name.unwrap_or("GunService")),
    }
}

/// Make a call over a connection (typically TLS with ALPN h2).
///
/// It does not wait for the server: the header of the answer comes with the
/// first message of the server, which takes ours to answer.
///
/// mihomo compat: transport/gun/gun.go `Transport.Dial`.
pub async fn connect_grpc<S>(
    stream: S,
    authority: &str,
    path: &str,
    user_agent: Option<&str>,
) -> Result<GrpcStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let user_agent = user_agent.filter(|name| !name.is_empty());
    let request = Request::post(format!("https://{authority}{path}"))
        .header("content-type", "application/grpc")
        .header("user-agent", user_agent.unwrap_or("grpc-go/1.36.0"))
        .body(())
        .context("invalid grpc-opts")?;
    let connection = handshake(stream, DEFAULT_STREAM_WINDOW).await?;
    Ok(GrpcStream {
        inner: H2Stream::open(connection, request)?,
        incoming: Bytes::new(),
        next: Next::Header(HEADER),
    })
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::time::Duration;

    use h2::server::SendResponse;
    use h2::RecvStream;
    use http::Response;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};

    use super::*;

    #[test]
    fn a_message_has_one_field() {
        assert_eq!(message(b"hi")[..], *b"\0\0\0\0\x04\x0a\x02hi");
        // From 128 bytes on the length of the data takes more than one.
        let long = message(&[7; 300]);
        assert_eq!(long[..8], *b"\0\0\0\x01\x2f\x0a\xac\x02");
        assert_eq!(long[8..], [7; 300]);
    }

    /// What is in `messages` when they come in pieces of `size` bytes and are
    /// read `room` bytes at a time.
    fn read_all(messages: &Bytes, size: usize, room: usize) -> io::Result<Vec<u8>> {
        let (mut data, mut next) = (Vec::new(), Next::Header(HEADER));
        for piece in messages.chunks(size) {
            let mut piece = messages.slice_ref(piece);
            while !piece.is_empty() {
                let mut buf = vec![0; room];
                let mut buf = ReadBuf::new(&mut buf);
                read_messages(&mut piece, &mut next, &mut buf)?;
                data.extend_from_slice(buf.filled());
            }
        }
        Ok(data)
    }

    #[test]
    fn messages_are_read_however_they_are_cut() {
        let words = [&b"first"[..], b"", &[7; 300], b"last"];
        let messages: Bytes = words.map(message).concat().into();
        for size in (1..20).chain([100, 1000]) {
            for room in [1, 3, 1000] {
                assert_eq!(read_all(&messages, size, room).unwrap(), words.concat());
            }
        }
        // No length has so many bytes.
        let endless: Bytes = [&[0; HEADER][..], &[0x80; 11]].concat().into();
        assert!(read_all(&endless, 1, 10).is_err());
    }

    /// mihomo compat: gun.go `ServiceNameToPath`.
    #[test]
    fn the_service_name_makes_the_path() {
        for (name, path) in [
            (None, "/GunService/Tun"),
            (Some(""), "/GunService/Tun"),
            (Some("example"), "/example/Tun"),
            (Some("/my/own/path"), "/my/own/path"),
        ] {
            assert_eq!(call_path(name), path);
        }
    }

    /// A stream to a server that treats the first call with `serve`.
    async fn call<F>(
        serve: impl FnOnce(Request<RecvStream>, SendResponse<Bytes>) -> F + Send + 'static,
    ) -> GrpcStream
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let (client, server) = duplex(16 * 1024);
        tokio::spawn(serve_one(server, serve));
        connect_grpc(client, "example.com:443", "/GunService/Tun", None)
            .await
            .unwrap()
    }

    async fn serve_one<F>(
        server: DuplexStream,
        serve: impl FnOnce(Request<RecvStream>, SendResponse<Bytes>) -> F,
    ) where
        F: Future<Output = ()> + Send + 'static,
    {
        let mut connection = h2::server::handshake(server).await.unwrap();
        let (request, respond) = connection.accept().await.unwrap().unwrap();
        tokio::spawn(serve(request, respond));
        while connection.accept().await.is_some() {}
    }

    /// Regression: the dial waited for the header of the answer, which most
    /// servers send along with their first data.
    ///
    /// mihomo compat: gun.go `Transport.Dial` makes the round trip in the
    /// background.
    #[tokio::test]
    async fn a_server_may_answer_once_it_has_data() {
        let talk = async {
            let mut stream = call(|request, mut respond| async move {
                assert_eq!(request.method(), "POST");
                let address = "https://example.com:443/GunService/Tun";
                assert_eq!(request.uri(), address);
                assert_eq!(request.headers()["content-type"], "application/grpc");
                assert_eq!(request.headers()["user-agent"], "grpc-go/1.36.0");
                let data = request.into_body().data().await.unwrap().unwrap();
                assert_eq!(data, message(b"question"));
                let mut body = respond.send_response(Response::new(()), false).unwrap();
                body.send_data(message(b"answer"), true).unwrap();
            })
            .await;
            stream.write_all(b"question").await.unwrap();
            let mut answer = Vec::new();
            stream.read_to_end(&mut answer).await.unwrap();
            assert_eq!(answer, b"answer");
        };
        let limit = Duration::from_secs(10);
        tokio::time::timeout(limit, talk).await.expect("deadlock");
    }

    #[tokio::test]
    async fn a_refused_call_is_an_error() {
        let mut stream = call(|_, mut respond| async move {
            let refusal = Response::builder().status(404).body(()).unwrap();
            respond.send_response(refusal, true).unwrap();
        })
        .await;
        let error = stream.read_u8().await.unwrap_err();
        assert!(error.to_string().contains("404"), "{error}");
    }
}
