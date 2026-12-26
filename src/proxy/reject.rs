//! The outbound that refuses: REJECT, REJECT-DROP and `type: reject`. PASS and
//! PASS-RULE do as well if something else than a rule leads to them.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use anyhow::{bail, Result};
use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{sleep, Sleep};

use super::{OutboundHandler, OutboundPacketConn, ProxyStream};
use crate::common::addr::Address;
use crate::dns::DnsResolver;

/// How long a dropped connection stays silent (mihomo `C.DefaultDropTime`).
const DROP_TIME: Duration = Duration::from_secs(60);

/// The type of PASS: a rule that leads to it leaves the connection to the
/// rules after it, see [`crate::rules::Outbounds`].
pub const PASS: &str = "Pass";
/// The type of PASS-RULE, which is the same among sub-rules.
pub const PASS_RULE: &str = "PassRule";

/// mihomo compat: adapter/outbound/reject.go — dialing succeeds and gives a
/// peer that is gone already. A dial that fails would be repeated while the
/// client waits.
pub struct RejectOutbound {
    name: String,
    proto: &'static str,
}

impl RejectOutbound {
    pub fn new(name: &str) -> Self {
        Self::of_type(name, "Reject")
    }

    /// One that leaves the client waiting instead of hanging up.
    pub fn dropping(name: &str) -> Self {
        Self::of_type(name, "RejectDrop")
    }

    /// `proto` is [`PASS`] or [`PASS_RULE`].
    pub fn passing(name: &str, proto: &'static str) -> Self {
        Self::of_type(name, proto)
    }

    fn of_type(name: &str, proto: &'static str) -> Self {
        Self {
            name: name.to_string(),
            proto,
        }
    }
}

#[async_trait]
impl OutboundHandler for RejectOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto(&self) -> &str {
        self.proto
    }

    /// Without it a rule would be skipped for UDP, and what it rejects would
    /// be left to the rules after it.
    fn supports_udp(&self) -> bool {
        true
    }

    async fn connect_stream(
        &self,
        _target: &Address,
        _dns: &DnsResolver,
    ) -> Result<Box<dyn ProxyStream>> {
        let drops = self.proto == "RejectDrop";
        Ok(Box::new(Rejected {
            silence: drops.then(|| Box::pin(sleep(DROP_TIME))),
        }))
    }

    async fn connect_datagram(
        &self,
        _target: &Address,
        _dns: Arc<DnsResolver>,
    ) -> Result<Box<dyn OutboundPacketConn>> {
        Ok(Box::new(Rejected { silence: None }))
    }

    /// mihomo compat: reject.go ResolveUDP — nobody needs the address.
    async fn resolve_udp(
        &self,
        _host: &str,
        known: Option<IpAddr>,
        _dns: &DnsResolver,
    ) -> Result<IpAddr> {
        Ok(known.unwrap_or(Ipv4Addr::UNSPECIFIED.into()))
    }
}

/// mihomo compat: reject.go nopConn, dropConn and nopPacketConn.
struct Rejected {
    silence: Option<Pin<Box<Sleep>>>,
}

impl AsyncRead for Rejected {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(silence) = &mut self.silence {
            ready!(silence.as_mut().poll(cx));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Rejected {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[async_trait]
impl OutboundPacketConn for Rejected {
    async fn send_to(&self, data: &[u8], _target: &Address) -> Result<usize> {
        Ok(data.len())
    }

    async fn recv_from(&self, _buf: &mut [u8]) -> Result<(usize, Address)> {
        bail!("rejected")
    }

    async fn close(&self) -> Result<()> {
        Ok(())
    }
}
