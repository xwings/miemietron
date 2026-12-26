//! Shared transport stack for the adapters that layer a protocol header over
//! an interchangeable transport chain: VMess, VLESS and Trojan.
//!
//! All three build the same two-layer chain — an optional security layer (TLS
//! or Reality) with an optional application transport (WebSocket, gRPC, H2,
//! XHTTP) on top — and then wrap the result in their own protocol stream. They
//! used to each spell that chain out as a `match self.network.as_str()` nested
//! inside a Reality-vs-TLS branch, ~10 near-identical arms per adapter.
//!
//! Which layers a node asks for, and with what options, is not decided here:
//! see `proxy/carrier.rs`. This module only applies the [`TransportSpec`] it is
//! handed.
//!
//! The chain is modelled as nested enums rather than `Box<dyn>` so every read
//! and write stays statically dispatched — the relay already pays one vtable
//! hop through `Box<dyn ProxyStream>`, and there is no reason to add a second
//! one per layer.

use anyhow::{Context, Result};
use rand::seq::SliceRandom;
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio_rustls::client::TlsStream;

use super::grpc::{self, GrpcStream};
use super::h2_transport::{self, H2Stream};
use super::reality::{self, RealityConfig, RealityStream};
use super::tls::{self, TlsOptions};
use super::ws::{self, WsOptions, WsStream};
use super::xhttp::{self, XHttpConfig};

/// Generate `AsyncRead` + `AsyncWrite` for an enum whose every variant holds
/// one stream, by delegating to the active variant.
///
/// `poll_write_vectored` / `is_write_vectored` are delegated too: `TlsStream`
/// implements them, and swallowing that would quietly turn one vectored write
/// into several plain ones.
macro_rules! delegate_io {
    ($enum:ident, $($variant:ident),+ $(,)?) => {
        impl<S> AsyncRead for $enum<S>
        where
            S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                match self.get_mut() {
                    $($enum::$variant(s) => Pin::new(s).poll_read(cx, buf),)+
                }
            }
        }

        impl<S> AsyncWrite for $enum<S>
        where
            S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                match self.get_mut() {
                    $($enum::$variant(s) => Pin::new(s).poll_write(cx, buf),)+
                }
            }

            fn poll_write_vectored(
                self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                bufs: &[io::IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                match self.get_mut() {
                    $($enum::$variant(s) => Pin::new(s).poll_write_vectored(cx, bufs),)+
                }
            }

            fn is_write_vectored(&self) -> bool {
                match self {
                    $($enum::$variant(s) => s.is_write_vectored(),)+
                }
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                match self.get_mut() {
                    $($enum::$variant(s) => Pin::new(s).poll_flush(cx),)+
                }
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                match self.get_mut() {
                    $($enum::$variant(s) => Pin::new(s).poll_shutdown(cx),)+
                }
            }
        }
    };
}

/// The stream after the optional security layer.
///
/// `clippy::large_enum_variant` fires here because a rustls `TlsStream` is far
/// larger than a bare `TcpStream`. Boxing it would put a heap indirection on
/// every read and write, which is the one thing this module exists to avoid —
/// and it would not save anything in practice, since the whole chain already
/// lands inside the single `Box<dyn ProxyStream>` the adapter returns.
#[allow(clippy::large_enum_variant)]
pub enum Secured<S> {
    Plain(S),
    Tls(TlsStream<S>),
    /// REALITY runs on its own TLS 1.3 client, which can send the uTLS
    /// ClientHello mihomo sends (`transport/reality.rs`).
    Reality(RealityStream<S>),
}

delegate_io!(Secured, Plain, Tls, Reality);

/// The stream after the optional application-layer transport.
pub enum Layered<S> {
    Plain(S),
    Ws(WsStream<S>),
    Grpc(GrpcStream),
    H2(H2Stream),
    Xhttp(DuplexStream),
}

delegate_io!(Layered, Plain, Ws, Grpc, H2, Xhttp);

/// Which security layer, if any, the transport chain runs over.
pub enum SecuritySpec {
    /// Plain TCP. VMess and VLESS reach this when `tls: false`; Trojan never
    /// does (the protocol mandates TLS).
    None,
    Tls(TlsOptions),
    Reality(RealityConfig),
}

/// The application transport to layer on top of the security layer.
pub enum TransportKind {
    Plain,
    Ws(WsOptions),
    Grpc {
        authority: String,
        path: String,
        user_agent: Option<String>,
    },
    H2 {
        /// One of these is picked for each stream.
        hosts: Vec<String>,
        path: String,
    },
    /// Boxed because `XHttpConfig` is an order of magnitude larger than any
    /// other variant.
    Xhttp(Box<XHttpConfig>),
}

/// The chain that carries the streams of a node.
pub struct TransportSpec {
    /// Name of the protocol for the error context.
    pub label: &'static str,
    pub security: SecuritySpec,
    pub transport: TransportKind,
}

/// Build the security + transport chain over an already-connected stream.
///
/// The protocol header is *not* written here — the caller wraps the result in
/// its own `VmessStream` / `VlessStream` / `TrojanStream`.
pub async fn wrap_transport<S>(stream: S, spec: &TransportSpec) -> Result<Layered<Secured<S>>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let label = spec.label;
    // Kept because the old per-branch messages distinguished a failure over
    // Reality from one over plain TLS, which is worth knowing when debugging a
    // camouflaged handshake.
    let via = match spec.security {
        SecuritySpec::Reality(_) => " over Reality",
        _ => "",
    };

    let secured = match &spec.security {
        SecuritySpec::None => Secured::Plain(stream),
        SecuritySpec::Tls(opts) => Secured::Tls(
            tls::wrap_tls(stream, opts)
                .await
                .with_context(|| format!("{label}: TLS handshake failed"))?,
        ),
        SecuritySpec::Reality(config) => Secured::Reality(
            reality::wrap_reality(stream, config)
                .await
                .with_context(|| format!("{label}: Reality handshake failed"))?,
        ),
    };

    Ok(match &spec.transport {
        TransportKind::Plain => Layered::Plain(secured),
        TransportKind::Ws(opts) => Layered::Ws(
            ws::wrap_ws(secured, opts)
                .await
                .with_context(|| format!("{label}: WebSocket upgrade{via} failed"))?,
        ),
        TransportKind::Grpc {
            authority,
            path,
            user_agent,
        } => Layered::Grpc(
            grpc::connect_grpc(secured, authority, path, user_agent.as_deref())
                .await
                .with_context(|| format!("{label}: gRPC connect{via} failed"))?,
        ),
        TransportKind::H2 { hosts, path } => {
            let host = hosts.choose(&mut rand::thread_rng()).cloned();
            Layered::H2(
                h2_transport::connect_h2(secured, &host.unwrap_or_default(), path)
                    .await
                    .with_context(|| format!("{label}: H2 connect{via} failed"))?,
            )
        }
        TransportKind::Xhttp(config) => Layered::Xhttp(
            xhttp::connect_h2(secured, config.as_ref().clone())
                .await
                .with_context(|| format!("{label}: XHTTP connect{via} failed"))?,
        ),
    })
}
