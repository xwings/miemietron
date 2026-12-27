use pin_project_lite::pin_project;
use sha2::{Digest, Sha224};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::common::addr::{encode_socks5, Address};

/// Trojan command types.
pub const CMD_TCP: u8 = 0x01;
pub const CMD_UDP: u8 = 0x03;

const CRLF: &[u8] = b"\r\n";

/// Compute the hex-encoded SHA-224 hash of a password.
/// Trojan protocol uses this as the authentication token.
pub fn hex_sha224(password: &str) -> String {
    let mut hasher = Sha224::new();
    hasher.update(password.as_bytes());
    let result = hasher.finalize();
    hex::encode(result)
}

/// Encode a Trojan request header (without payload).
///
/// Format:
/// ```text
/// [sha224_hex(password): 56 bytes ASCII]
/// [CRLF]
/// [command: 1 byte]
/// [address: SOCKS5 format]
/// [CRLF]
/// ```
///
/// mihomo compat: the address is built by `adapter/outbound/util.go
/// serializesSocksAddr` and handed to `transport/trojan.WriteHeader`
/// (`adapter/outbound/trojan.go:158`), so the ATYP numbering is SOCKS5's
/// (1/3/4) — *not* VMess/VLESS's (1/2/3).
pub fn encode_request(password_hash: &str, cmd: u8, addr: &Address) -> Vec<u8> {
    let addr_bytes = encode_socks5(addr);
    let mut buf = Vec::with_capacity(56 + 2 + 1 + addr_bytes.len() + 2);

    // Password hash (56 hex chars)
    buf.extend_from_slice(password_hash.as_bytes());
    // CRLF
    buf.extend_from_slice(CRLF);
    // Command
    buf.push(cmd);
    // Address
    buf.extend_from_slice(&addr_bytes);
    // CRLF
    buf.extend_from_slice(CRLF);

    buf
}

/// State machine for the write side.
enum WriteState {
    /// Need to prepend the Trojan request header to the first write.
    NeedHeader(Vec<u8>),
    /// Header has been sent; pass through.
    Streaming,
}

pin_project! {
    /// A stream wrapper that handles the Trojan handshake transparently.
    ///
    /// - On the first `write`, prepends the Trojan request header + first payload.
    /// - Reads pass through immediately (Trojan has no response header).
    /// - After the first write, acts as a zero-overhead passthrough.
    pub struct TrojanStream<T> {
        #[pin]
        inner: T,
        write_state: WriteState,
    }
}

impl<T> TrojanStream<T> {
    /// Create a new Trojan stream.
    ///
    /// `header` is the pre-encoded Trojan request header (from `encode_request`).
    pub fn new(inner: T, header: Vec<u8>) -> Self {
        Self {
            inner,
            write_state: WriteState::NeedHeader(header),
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for TrojanStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Trojan has no response header. Pure passthrough.
        self.project().inner.poll_read(cx, buf)
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TrojanStream<T> {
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
                // The tunnel sends the header on its own right after the
                // dial (`Handshake::AtDial`), as mihomo does; a caller that
                // writes first gets it in front of its payload.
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
                                "Trojan header write returned 0",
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

    /// mihomo compat: adapter/outbound/util.go serializesSocksAddr. The type of
    /// a domain is the 3 of SOCKS5, not the 2 of VLESS.
    #[test]
    fn a_request_has_the_hash_of_the_password_and_a_socks5_address() {
        let target = Address::domain("example.com", 443);
        let request = encode_request(&hex_sha224("password"), CMD_TCP, &target);
        let hash = b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01";
        let expected = [&hash[..], b"\r\n\x01\x03\x0bexample.com\x01\xbb\r\n"].concat();
        assert_eq!(request, expected);
    }
}
