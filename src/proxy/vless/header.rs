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

    /// mihomo compat: transport/vless/conn.go sendRequest. The port comes
    /// before the address, whose types are 1, 2 and 3, not those of SOCKS5.
    #[test]
    fn a_request_names_the_user_the_flow_and_the_destination() {
        let uuid = user_id("11111111-2222-3333-4444-555555555555");
        for (flow, addons, target, address) in [
            (
                None,
                &b"\0"[..],
                Address::ip("1.2.3.4:80".parse().unwrap()),
                &b"\0\x50\x01\x01\x02\x03\x04"[..],
            ),
            (
                Some(""),
                b"\0",
                Address::domain("example.com", 443),
                b"\x01\xbb\x02\x0bexample.com",
            ),
            (
                Some("xtls-rprx-vision"),
                b"\x12\x12\x10xtls-rprx-vision",
                Address::ip("[2001:db8::7]:53".parse().unwrap()),
                b"\0\x35\x03\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x07",
            ),
        ] {
            let request = encode_request_with_flow(&uuid, CMD_TCP, Some(&target), flow);
            let expected = [&b"\0"[..], &uuid, addons, b"\x01", address].concat();
            assert_eq!(request, expected, "{flow:?} {target}");
        }
    }
}
