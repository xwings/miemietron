use pin_project_lite::pin_project;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use uuid::Uuid;

use crate::common::addr::{encode_vmess, Address};

/// VLESS protocol version.
const VLESS_VERSION: u8 = 0x00;

/// VLESS command types.
pub const CMD_TCP: u8 = 0x01;
pub const CMD_UDP: u8 = 0x02;
pub const CMD_MUX: u8 = 0x03;

/// The bytes a user is known by, for `uuid` in the config: a UUID, or any other
/// text, which stands for one as well.
///
/// mihomo compat: common/utils/uuid.go UUIDMap.
pub fn user_id(uuid: &str) -> [u8; 16] {
    let name = || Uuid::new_v5(&Uuid::nil(), uuid.as_bytes());
    Uuid::parse_str(uuid)
        .unwrap_or_else(|_| name())
        .into_bytes()
}

/// Encode a VLESS request header with an optional flow addon.
///
/// Format:
/// ```text
/// [version: 1]  [uuid: 16]  [addon_len: 1]  [addons: variable]
/// [command: 1]  [address: variable]
/// ```
///
/// A mux stream has no address: `addr` is `None`.
///
/// When `flow` is `Some("xtls-rprx-vision")`, the addon is encoded as a
/// minimal protobuf message:
///
/// ```text
/// field 2 (string): tag = (2 << 3) | 2 = 0x12
///   length: len(flow)
///   value:  flow bytes
/// ```
///
/// The addon length byte encodes the total size of the protobuf payload.
pub fn encode_request_with_flow(
    uuid: &[u8; 16],
    cmd: u8,
    addr: Option<&Address>,
    flow: Option<&str>,
) -> Vec<u8> {
    let addr_bytes = addr.map(encode_vmess).unwrap_or_default();

    // Build the addon bytes (protobuf-encoded flow string).
    let addon_bytes: Vec<u8> = match flow {
        Some(f) if !f.is_empty() => {
            // Protobuf: field 2, wire type 2 (length-delimited) = tag 0x12
            let flow_bytes = f.as_bytes();
            let mut addon = Vec::with_capacity(2 + flow_bytes.len());
            addon.push(0x12); // tag: field 2, wire type 2
            addon.push(flow_bytes.len() as u8); // varint length (flow < 128 bytes)
            addon.extend_from_slice(flow_bytes);
            addon
        }
        _ => Vec::new(),
    };

    let mut buf = Vec::with_capacity(1 + 16 + 1 + addon_bytes.len() + 1 + addr_bytes.len());

    // Version
    buf.push(VLESS_VERSION);
    // UUID
    buf.extend_from_slice(uuid);
    // Addon length
    buf.push(addon_bytes.len() as u8);
    // Addon payload
    buf.extend_from_slice(&addon_bytes);
    // Command
    buf.push(cmd);
    // Address
    buf.extend_from_slice(&addr_bytes);

    buf
}

/// State machine for the VLESS stream wrapper.
enum ReadState {
    /// Waiting to read the VLESS response header.
    WaitingResponse,
    /// Response header has been consumed; pass through.
    Streaming,
}

enum WriteState {
    /// Need to prepend the VLESS request header to the first write.
    NeedHeader(Vec<u8>),
    /// Header has been sent; pass through.
    Streaming,
}

pin_project! {
    /// A stream wrapper that handles the VLESS handshake transparently.
    ///
    /// - On the first `write`, prepends the VLESS request header.
    /// - On the first `read`, consumes the VLESS response header.
    /// - After handshake, acts as a zero-overhead passthrough.
    pub struct VlessStream<T> {
        #[pin]
        inner: T,
        read_state: ReadState,
        write_state: WriteState,
        // Buffer for response header bytes being read.
        resp_buf: Vec<u8>,
    }
}

impl<T> VlessStream<T> {
    /// Create a new VLESS stream.
    ///
    /// `header` is the pre-encoded VLESS request header (from `encode_request_with_flow`).
    pub fn new(inner: T, header: Vec<u8>) -> Self {
        Self {
            inner,
            read_state: ReadState::WaitingResponse,
            write_state: WriteState::NeedHeader(header),
            resp_buf: Vec::new(),
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for VlessStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut this = self.project();

        match this.read_state {
            ReadState::Streaming => {
                // Passthrough
                this.inner.poll_read(cx, buf)
            }
            ReadState::WaitingResponse => {
                // We need to read at least 2 bytes: [version][addon_len]
                // Then `addon_len` more bytes for the addons.
                // Use a small temporary buffer to read bytes one-at-a-time
                // until we have enough to skip the response header.
                loop {
                    let needed = if this.resp_buf.len() < 2 {
                        // Still reading version + addon_len
                        2 - this.resp_buf.len()
                    } else {
                        if this.resp_buf[0] != VLESS_VERSION {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected VLESS response version",
                            )));
                        }
                        // We know the addon length
                        let addon_len = this.resp_buf[1] as usize;
                        let total = 2 + addon_len;
                        if this.resp_buf.len() >= total {
                            // Response header fully consumed. Switch to streaming.
                            *this.read_state = ReadState::Streaming;
                            return this.inner.poll_read(cx, buf);
                        }
                        total - this.resp_buf.len()
                    };

                    // Read into a small stack buffer. `needed` never exceeds the
                    // addon length (a u8, so at most 255 bytes), so a fixed
                    // 255-byte array covers every read without heap allocation.
                    let mut tmp = [0u8; 255];
                    let mut tmp_buf = ReadBuf::new(&mut tmp[..needed]);
                    match this.inner.as_mut().poll_read(cx, &mut tmp_buf) {
                        Poll::Ready(Ok(())) => {
                            let filled = tmp_buf.filled();
                            if filled.is_empty() {
                                // EOF before full response header
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "VLESS response header truncated",
                                )));
                            }
                            this.resp_buf.extend_from_slice(filled);
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VlessStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut this = self.project();

        match this.write_state {
            WriteState::Streaming => {
                // Passthrough
                this.inner.poll_write(cx, buf)
            }
            WriteState::NeedHeader(ref mut header) => {
                // Combine header + first payload into a single write for efficiency.
                let mut combined = std::mem::take(header);
                let header_len = combined.len();
                combined.extend_from_slice(buf);

                // Drain the combined buffer. We must never return Ok(0) on a
                // partial header write: tokio's write_all treats Ok(0) as a
                // fatal WriteZero and kills the connection. Loop until the
                // header is fully sent, parking the remainder on Pending.
                let mut pos = 0;
                loop {
                    if pos >= combined.len() {
                        // Header (and any user bytes) fully sent.
                        *this.write_state = WriteState::Streaming;
                        return Poll::Ready(Ok(pos - header_len));
                    }
                    match this.inner.as_mut().poll_write(cx, &combined[pos..]) {
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "VLESS header write returned 0",
                            )));
                        }
                        Poll::Ready(Ok(n)) => {
                            pos += n;
                            if pos >= header_len {
                                // Header fully sent; report the user bytes written.
                                *this.write_state = WriteState::Streaming;
                                return Poll::Ready(Ok(pos - header_len));
                            }
                        }
                        Poll::Ready(Err(e)) => {
                            *this.write_state =
                                WriteState::NeedHeader(combined[pos..header_len].to_vec());
                            return Poll::Ready(Err(e));
                        }
                        Poll::Pending => {
                            *this.write_state =
                                WriteState::NeedHeader(combined[pos..header_len].to_vec());
                            return Poll::Pending;
                        }
                    }
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().inner.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().inner.poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

    /// Regression: a config with a name instead of a UUID did not load, and
    /// one of 32 bytes in other characters ended the program.
    ///
    /// mihomo compat: common/utils/uuid_test.go.
    #[test]
    fn a_name_stands_for_a_uuid() {
        for (name, uuid) in [
            (
                "82410302-039e-41b6-98b0-d964084b4170",
                "82410302039e41b698b0d964084b4170",
            ),
            (
                "82410302039e41b698b0d964084b4170",
                "82410302039e41b698b0d964084b4170",
            ),
            ("123456", "f859842592f25508a0714fc67f9040ac"),
            ("a9dk23bz0", "c91481b6fc0f5d9eb1665ddf07b9c3c5"),
            ("中文123", "145c544c222959e58dbb3f33b7610d26"),
        ] {
            assert_eq!(hex::encode(user_id(name)), uuid);
        }
        let wide = "a中文中文中文中文中文b";
        assert_eq!(wide.len(), 32);
        user_id(wide);
    }

    #[test]
    fn encode_address_ipv4() {
        let sock = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 443));
        let addr = Address::Ip(sock);
        let encoded = encode_vmess(&addr);
        // mihomo compat: port (BE) then address type.
        assert_eq!(&encoded[0..2], &443u16.to_be_bytes());
        assert_eq!(encoded[2], 0x01);
        assert_eq!(&encoded[3..7], &[10, 0, 0, 1]);
    }

    #[test]
    fn encode_address_ipv6() {
        let sock = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 80, 0, 0));
        let addr = Address::Ip(sock);
        let encoded = encode_vmess(&addr);
        assert_eq!(&encoded[0..2], &80u16.to_be_bytes());
        assert_eq!(encoded[2], 0x03);
        assert_eq!(encoded.len(), 2 + 1 + 16);
    }

    #[test]
    fn encode_address_domain() {
        let addr = Address::Domain("test.com".to_string(), 8443);
        let encoded = encode_vmess(&addr);
        assert_eq!(&encoded[0..2], &8443u16.to_be_bytes());
        assert_eq!(encoded[2], 0x02);
        assert_eq!(encoded[3], 8); // "test.com".len()
        assert_eq!(&encoded[4..12], b"test.com");
    }

    #[test]
    fn encode_request_header() {
        let uuid = user_id("11111111-2222-3333-4444-555555555555");
        let addr = Address::Domain("example.com".to_string(), 443);
        let header = encode_request_with_flow(&uuid, CMD_TCP, Some(&addr), None);

        // Version
        assert_eq!(header[0], VLESS_VERSION);
        // UUID (bytes 1..17)
        assert_eq!(&header[1..17], &uuid);
        // Addon length
        assert_eq!(header[17], 0x00);
        // Command
        assert_eq!(header[18], CMD_TCP);
        // mihomo compat: VLESS order is port (BE) THEN address type.
        assert_eq!(&header[19..21], &443u16.to_be_bytes());
        assert_eq!(header[21], 0x02); // VMess/VLESS domain tag
        assert_eq!(header[22], 11); // "example.com".len()
        assert_eq!(&header[23..34], b"example.com");
    }

    #[test]
    fn encode_request_with_vision_flow() {
        let uuid = user_id("11111111-2222-3333-4444-555555555555");
        let addr = Address::Domain("example.com".to_string(), 443);
        let flow = "xtls-rprx-vision";
        let header = encode_request_with_flow(&uuid, CMD_TCP, Some(&addr), Some(flow));

        // Version
        assert_eq!(header[0], VLESS_VERSION);
        // UUID (bytes 1..17)
        assert_eq!(&header[1..17], &uuid);
        // Addon length: 2 (tag + len) + 16 (flow string) = 18
        assert_eq!(header[17], 18);
        // Addon: protobuf tag for field 2, wire type 2
        assert_eq!(header[18], 0x12);
        // Addon: length of flow string
        assert_eq!(header[19], 16);
        // Addon: flow string
        assert_eq!(&header[20..36], flow.as_bytes());
        // Command (after addon)
        assert_eq!(header[36], CMD_TCP);
        // mihomo compat: port (BE) then address type.
        assert_eq!(&header[37..39], &443u16.to_be_bytes());
        assert_eq!(header[39], 0x02);
    }

    #[test]
    fn encode_request_no_flow_matches_empty_flow() {
        let uuid = user_id("11111111-2222-3333-4444-555555555555");
        let addr = Address::Domain("example.com".to_string(), 443);

        let h1 = encode_request_with_flow(&uuid, CMD_TCP, Some(&addr), None);
        let h2 = encode_request_with_flow(&uuid, CMD_TCP, Some(&addr), Some(""));

        assert_eq!(h1, h2);
    }
}
