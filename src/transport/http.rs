//! Connections for hyper's HTTP client.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use anyhow::Result;
use http::Uri;
use hyper_util::client::legacy::connect::{Connected, Connection};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::tls::{wrap_tls, TlsOptions};
use crate::common::addr::Address;
use crate::proxy::ProxyStream;

fn is_https(uri: &Uri) -> bool {
    uri.scheme_str() == Some("https")
}

/// The server that has what `uri` stands for.
pub fn server_of(uri: &Uri) -> Address {
    let default_port = if is_https(uri) { 443 } else { 80 };
    let port = uri.port_u16().unwrap_or(default_port);
    Address::of_host(uri.host().unwrap_or_default(), port)
}

/// A connection, and what to speak on it.
pub struct HttpConnection {
    stream: Box<dyn ProxyStream>,
    h2: bool,
}

impl HttpConnection {
    /// Get `stream` ready for requests to the server of `uri` it leads to:
    /// over TLS for https, with the HTTP versions of `alpn` to choose from.
    pub async fn new(
        stream: Box<dyn ProxyStream>,
        uri: &Uri,
        alpn: &[&str],
        skip_cert_verify: bool,
    ) -> Result<Self> {
        if !is_https(uri) {
            return Ok(Self { stream, h2: false });
        }
        let options = TlsOptions {
            sni: server_of(uri).host(),
            skip_cert_verify,
            alpn: alpn.iter().map(|version| version.to_string()).collect(),
            ..Default::default()
        };
        let stream = wrap_tls(stream, &options).await?;
        let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
        let stream = Box::new(stream);
        Ok(Self { stream, h2 })
    }
}

impl Connection for HttpConnection {
    fn connected(&self) -> Connected {
        match self.h2 {
            true => Connected::new().negotiated_h2(),
            false => Connected::new(),
        }
    }
}

impl AsyncRead for HttpConnection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for HttpConnection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
