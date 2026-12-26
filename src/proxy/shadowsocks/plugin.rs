//! Shadowsocks plugin implementations: simple-obfs, v2ray-plugin.
//!
//! Each plugin wraps the raw TCP stream *before* the AEAD encryption layer,
//! providing obfuscation or transport encapsulation.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use std::time::UNIX_EPOCH;

use base64::Engine;
use rand::Rng;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader, ReadBuf};

use super::stream::poll_drain;
use crate::proxy::ProxyStream;
use crate::transport::tls::{wrap_tls, TlsOptions};
use crate::transport::ws::{wrap_ws, WsOptions};

/// Parsed plugin options extracted from the config `plugin-opts` map. An
/// option that is not set is `None` (or `false`): each plugin has defaults
/// of its own.
#[derive(Debug, Clone, Default)]
pub struct PluginOpts {
    pub mode: Option<String>,
    pub host: Option<String>,
    pub path: Option<String>,
    pub tls: bool,
    pub skip_cert_verify: bool,
    pub fingerprint: Option<String>,
    pub mux: Option<bool>,
    pub v2ray_http_upgrade: bool,
    pub v2ray_http_upgrade_fast_open: bool,
}

impl PluginOpts {
    /// Parse plugin options from the serde_yaml value map.
    pub fn from_map(map: &HashMap<String, serde_yaml::Value>) -> Self {
        let get_str = |key: &str| -> Option<String> {
            map.get(key).and_then(|v| match v {
                serde_yaml::Value::String(s) => Some(s.clone()),
                _ => serde_yaml::to_string(v).ok().map(|s| s.trim().to_string()),
            })
        };
        let get_bool = |key: &str| -> Option<bool> {
            map.get(key).map(|v| match v {
                serde_yaml::Value::Bool(b) => *b,
                // mihomo compat: structure.go decodeBool.
                serde_yaml::Value::Number(n) => n.as_i64() != Some(0),
                serde_yaml::Value::String(s) => s == "true" || s == "1",
                _ => false,
            })
        };
        Self {
            mode: get_str("mode"),
            host: get_str("host"),
            path: get_str("path"),
            tls: get_bool("tls").unwrap_or(false),
            skip_cert_verify: get_bool("skip-cert-verify").unwrap_or(false),
            fingerprint: get_str("fingerprint"),
            mux: get_bool("mux"),
            v2ray_http_upgrade: get_bool("v2ray-http-upgrade").unwrap_or(false),
            v2ray_http_upgrade_fast_open: get_bool("v2ray-http-upgrade-fast-open").unwrap_or(false),
        }
    }
}

/// The most that is written to an [`ObfsStream`] in one piece (`chunkSize`).
const CHUNK_SIZE: usize = 16 * 1024;
/// A record's type, version and length.
const RECORD_HEADER: usize = 5;
/// The server's first payload comes after a ServerHello of 96 bytes, a
/// ChangeCipherSpec of 6 and the header of a record.
const SERVER_GREETING: usize = 96 + 6 + RECORD_HEADER;
/// Where the header of an HTTP response ends.
const HEADER_END: &[u8] = b"\r\n\r\n";

/// A stream that simple-obfs makes look like an HTTP upgrade, or like a TLS
/// session whose ClientHello carries the first payload as a session ticket.
///
/// mihomo compat: transport/simple-obfs/http.go, tls.go.
pub struct ObfsStream<T> {
    inner: BufReader<T>,
    host: String,
    is_tls: bool,
    /// Whether the request or ClientHello is still to be sent.
    is_new: bool,
    /// What the connection did not take yet of the last write.
    pending: Vec<u8>,
    pending_pos: usize,
    incoming: Incoming,
}

/// What comes next from the server.
enum Incoming {
    /// The header of the HTTP response, of whose [`HEADER_END`] so many bytes
    /// were there.
    Response(usize),
    /// So many bytes until the next payload, its length last.
    Header { left: usize, length: u16 },
    /// So many bytes of a payload.
    Payload(usize),
    /// The payload, to the end.
    Plain,
}

impl<T: AsyncRead + AsyncWrite + Unpin> ObfsStream<T> {
    /// In the disguise of an HTTP upgrade. `port` is the server's.
    pub fn new_http(inner: T, host: &str, port: u16) -> Self {
        let host = match port {
            80 => host.to_string(),
            _ => format!("{host}:{port}"),
        };
        Self::new(inner, host, false, Incoming::Response(0))
    }

    /// In the disguise of a TLS session.
    pub fn new_tls(inner: T, host: &str) -> Self {
        let greeting = Incoming::Header {
            left: SERVER_GREETING,
            length: 0,
        };
        Self::new(inner, host.to_string(), true, greeting)
    }

    fn new(inner: T, host: String, is_tls: bool, incoming: Incoming) -> Self {
        Self {
            inner: BufReader::new(inner),
            host,
            is_tls,
            is_new: true,
            pending: Vec::new(),
            pending_pos: 0,
            incoming,
        }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let inner = Pin::new(&mut self.inner);
        poll_drain(inner, cx, &self.pending, &mut self.pending_pos)
    }
}

/// The request of an HTTP upgrade with a payload for its body.
fn upgrade_request(host: &str, payload: &[u8]) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let key = base64::engine::general_purpose::URL_SAFE.encode(rng.gen::<[u8; 16]>());
    let header = format!(
        "GET / HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: curl/7.{}.{}\r\n\
         Content-Length: {}\r\n\
         Connection: Upgrade\r\n\
         Sec-Websocket-Key: {key}\r\n\
         Upgrade: websocket\r\n\
         \r\n",
        rng.gen_range(0..54),
        rng.gen_range(0..2),
        payload.len(),
    );
    [header.as_bytes(), payload].concat()
}

/// A record with a ClientHello for `host` that has `payload` for its session
/// ticket.
///
/// mihomo compat: tls.go makeClientHelloMsg — the server counts the bytes
/// before and after the payload, so every field has to be as long as there.
fn client_hello(host: &str, payload: &[u8]) -> Vec<u8> {
    let now = crate::ntp::now().duration_since(UNIX_EPOCH);
    let seconds = now.unwrap_or_default().as_secs() as u32;
    let mut rng = rand::thread_rng();
    let length = |base: usize| ((base + payload.len() + host.len()) as u16).to_be_bytes();
    let name_length = |base: usize| ((base + host.len()) as u16).to_be_bytes();
    [
        // Handshake record, TLS 1.0
        &[0x16, 0x03, 0x01][..],
        &length(212),
        // ClientHello, TLS 1.2
        &[0x01, 0x00],
        &length(208),
        &[0x03, 0x03],
        // Random, session ID
        &seconds.to_be_bytes(),
        &rng.gen::<[u8; 28]>(),
        &[32],
        &rng.gen::<[u8; 32]>(),
        // Cipher suites
        &[0x00, 0x38],
        &[
            0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b,
            0xc0, 0x2f, 0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27,
            0x00, 0x67, 0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33,
            0x00, 0x9d, 0x00, 0x9c, 0x00, 0x3d, 0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
        ],
        // No compression
        &[0x01, 0x00],
        // Extensions: session ticket
        &length(79),
        &[0x00, 0x23],
        &(payload.len() as u16).to_be_bytes(),
        payload,
        // Server name
        &[0x00, 0x00],
        &name_length(5),
        &name_length(3),
        &[0x00],
        &name_length(0),
        host.as_bytes(),
        // Point formats, groups
        &[0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02],
        &[
            0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18,
        ],
        // Signature algorithms
        &[
            0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05, 0x01,
            0x05, 0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x03, 0x01, 0x03, 0x02,
            0x03, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03,
        ],
        // Encrypt-then-MAC, extended master secret
        &[0x00, 0x16, 0x00, 0x00],
        &[0x00, 0x17, 0x00, 0x00],
    ]
    .concat()
}

/// A TLS 1.2 record with application data.
fn data_record(payload: &[u8]) -> Vec<u8> {
    let length = (payload.len() as u16).to_be_bytes();
    [&[0x17, 0x03, 0x03], &length[..], payload].concat()
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for ObfsStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            match &mut this.incoming {
                Incoming::Plain => return Pin::new(&mut this.inner).poll_read(cx, buf),
                Incoming::Payload(left) => {
                    let most = buf.remaining().min(*left);
                    let mut part = ReadBuf::new(buf.initialize_unfilled_to(most));
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut part))?;
                    let read = part.filled().len();
                    if read == 0 {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    buf.advance(read);
                    *left -= read;
                    if *left == 0 {
                        this.incoming = Incoming::Header {
                            left: RECORD_HEADER,
                            length: 0,
                        };
                    }
                    return Poll::Ready(Ok(()));
                }
                Incoming::Response(_) | Incoming::Header { .. } => {}
            }

            let unread = ready!(Pin::new(&mut this.inner).poll_fill_buf(cx))?;
            if unread.is_empty() {
                return Poll::Ready(match this.incoming {
                    // Between two records is where a stream may end.
                    Incoming::Header {
                        left: RECORD_HEADER,
                        ..
                    } => Ok(()),
                    _ => Err(io::ErrorKind::UnexpectedEof.into()),
                });
            }
            let mut skipped = 0;
            for byte in unread {
                skipped += 1;
                match &mut this.incoming {
                    Incoming::Response(matched) => {
                        *matched = match *byte {
                            byte if byte == HEADER_END[*matched] => *matched + 1,
                            b'\r' => 1,
                            _ => 0,
                        };
                        if *matched == HEADER_END.len() {
                            this.incoming = Incoming::Plain;
                        }
                    }
                    Incoming::Header { left, length } => {
                        *length = *length << 8 | u16::from(*byte);
                        *left -= 1;
                        if *left == 0 {
                            this.incoming = match *length {
                                0 => Incoming::Header {
                                    left: RECORD_HEADER,
                                    length: 0,
                                },
                                length => Incoming::Payload(length.into()),
                            };
                        }
                    }
                    Incoming::Payload(_) | Incoming::Plain => {
                        skipped -= 1;
                        break;
                    }
                }
            }
            this.inner.consume(skipped);
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ObfsStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let data = &data[..data.len().min(CHUNK_SIZE)];
        this.pending = match (this.is_tls, this.is_new) {
            (false, true) => upgrade_request(&this.host, data),
            (false, false) => return Pin::new(&mut this.inner).poll_write(cx, data),
            (true, true) => client_hello(&this.host, data),
            (true, false) => data_record(data),
        };
        this.pending_pos = 0;
        this.is_new = false;
        // What the connection refuses waits for the next write or flush.
        if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Connect through v2ray-plugin (WebSocket transport, optionally over TLS).
///
/// Returns a stream suitable for wrapping in `SsStream`.
pub async fn connect_v2ray_plugin<S>(
    stream: S,
    tls: Option<&TlsOptions>,
    ws: &WsOptions,
) -> anyhow::Result<Box<dyn ProxyStream>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    Ok(match tls {
        Some(tls) => Box::new(wrap_ws(wrap_tls(stream, tls).await?, ws).await?),
        None => Box::new(wrap_ws(stream, ws).await?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    #[test]
    fn plugin_opts_parsing() {
        let mut map = HashMap::new();
        map.insert(
            "mode".to_string(),
            serde_yaml::Value::String("http".to_string()),
        );
        map.insert(
            "host".to_string(),
            serde_yaml::Value::String("example.com".to_string()),
        );
        map.insert("tls".to_string(), serde_yaml::Value::Bool(true));
        map.insert("mux".to_string(), serde_yaml::Value::Bool(false));
        map.insert("skip-cert-verify".to_string(), 1.into());
        map.insert("v2ray-http-upgrade-fast-open".to_string(), 0.into());

        let opts = PluginOpts::from_map(&map);
        assert_eq!(opts.mode.as_deref(), Some("http"));
        assert_eq!(opts.host.as_deref(), Some("example.com"));
        assert!(opts.tls);
        assert_eq!(opts.mux, Some(false));
        assert!(!opts.v2ray_http_upgrade);
        // Regression: numbers were no booleans here, as they are elsewhere.
        assert!(opts.skip_cert_verify && !opts.v2ray_http_upgrade_fast_open);

        // Unset options stay unset: the defaults differ per plugin.
        let unset = PluginOpts::from_map(&HashMap::new());
        assert_eq!(unset.host, None);
        assert_eq!(unset.mux, None);
    }

    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| i as u8).collect()
    }

    /// Everything `client` sends when `payload` is written to it.
    async fn sent(
        wrap: impl FnOnce(DuplexStream) -> ObfsStream<DuplexStream>,
        payload: &[u8],
    ) -> Vec<u8> {
        // Much less than what is written fits in.
        let (client, mut server) = tokio::io::duplex(1000);
        let mut client = wrap(client);
        let write = async {
            client.write_all(payload).await.unwrap();
            client.shutdown().await.unwrap();
        };
        let mut sent = Vec::new();
        let (_, read) = tokio::join!(write, server.read_to_end(&mut sent));
        read.unwrap();
        sent
    }

    /// What `client` makes of `answer`, which arrives a few bytes at a time.
    async fn received(
        wrap: impl FnOnce(DuplexStream) -> ObfsStream<DuplexStream>,
        answer: &[u8],
    ) -> io::Result<Vec<u8>> {
        let (client, mut server) = tokio::io::duplex(7);
        let mut client = wrap(client);
        let write = async move { server.write_all(answer).await.unwrap() };
        let mut received = Vec::new();
        let (_, read) = tokio::join!(write, client.read_to_end(&mut received));
        read.map(|_| received)
    }

    /// Regression: the port and the key were missing.
    ///
    /// mihomo compat: transport/simple-obfs/http.go.
    #[tokio::test]
    async fn an_http_upgrade_is_the_disguise() {
        let payload = payload(40_000);
        let sent = sent(|c| ObfsStream::new_http(c, "example.com", 8388), &payload).await;
        let end = sent.windows(4).position(|w| w == HEADER_END).unwrap() + 4;
        let header = std::str::from_utf8(&sent[..end]).unwrap();
        assert!(header.starts_with("GET / HTTP/1.1\r\nHost: example.com:8388\r\n"));
        // The body is the first write, and the rest follows as it is.
        for line in [
            "\r\nUser-Agent: curl/7.",
            "\r\nContent-Length: 16384\r\n",
            "\r\nConnection: Upgrade\r\n",
            "\r\nSec-Websocket-Key: ",
            "\r\nUpgrade: websocket\r\n",
        ] {
            assert!(header.contains(line), "{line} {header}");
        }
        assert!(sent[end..] == payload);
        assert!(upgrade_request("example.com", b"").starts_with(b"GET / HTTP/1.1\r\n"));

        let answer = [b"HTTP/1.1 101 \r\r\nServer: x\r\n\r\n", &payload[..]].concat();
        let received = received(|c| ObfsStream::new_http(c, "example.com", 80), &answer).await;
        assert!(received.unwrap() == payload);
    }

    /// Regression: the first payload came in a record after the ClientHello,
    /// where no server looks for it, the server's greeting was taken for
    /// payload, and the end of what was written got lost.
    ///
    /// mihomo compat: transport/simple-obfs/tls_server.go.
    #[tokio::test]
    async fn a_tls_session_is_the_disguise() {
        fn take<'a>(sent: &mut &'a [u8], len: usize) -> &'a [u8] {
            let (taken, rest) = sent.split_at(len);
            *sent = rest;
            taken
        }
        // So many bytes to skip, then a length and as many bytes.
        fn read<'a>(sent: &mut &'a [u8], skipped: usize) -> &'a [u8] {
            take(sent, skipped);
            let length = take(sent, 2);
            take(sent, u16::from_be_bytes([length[0], length[1]]).into())
        }

        let payload = payload(40_000);
        match crate::sniffer::sniff_domain_ex(&client_hello("example.com", &payload[..500])) {
            crate::sniffer::SniffAttempt::Found(name) => assert_eq!(name, "example.com"),
            _ => panic!("not a ClientHello"),
        }
        let sent = sent(|c| ObfsStream::new_tls(c, "example.com"), &payload).await;
        let hello = read(&mut &sent[..], 3).len() + RECORD_HEADER;

        let mut left = &sent[..];
        let mut arrived = read(&mut left, 140).to_vec();
        assert!(!arrived.is_empty(), "the hello has nothing in its ticket");
        assert_eq!(read(&mut left, 7), b"example.com");
        take(&mut left, 66);
        assert_eq!(sent.len() - left.len(), hello);
        while !left.is_empty() {
            assert_eq!(left[..3], [0x17, 0x03, 0x03]);
            arrived.extend_from_slice(read(&mut left, 3));
        }
        assert!(arrived == payload);

        let (first, rest) = payload.split_at(300);
        let mut answer = vec![0x16; SERVER_GREETING - 2];
        answer.extend_from_slice(&(first.len() as u16).to_be_bytes());
        answer.extend_from_slice(first);
        for part in rest.chunks(16_000) {
            answer.extend(data_record(b""));
            answer.extend(data_record(part));
        }
        let wrap = |c| ObfsStream::new_tls(c, "example.com");
        assert!(received(wrap, &answer).await.unwrap() == payload);
        answer.pop();
        let error = received(wrap, &answer).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }
}
