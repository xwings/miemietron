pub mod header;
mod packet;

use std::sync::Arc;

use anyhow::{Context, Result};
use async_trait::async_trait;

use crate::common::addr::Address;
use crate::config::proxy::ProxyConfig;
use crate::dns::DnsResolver;
use crate::proxy::carrier::{Carrier, Protocol};
use crate::proxy::datagrams::StreamPacketConn;
use crate::proxy::{Handshake, OutboundHandler, OutboundPacketConn, ProxyStream};

use header::{encode_request, hex_sha224, TrojanStream, CMD_TCP, CMD_UDP};
use packet::TrojanPackets;

/// Trojan outbound proxy handler.
pub struct TrojanOutbound {
    name: String,
    password_hash: String,
    carrier: Carrier,
    udp: bool,
}

impl TrojanOutbound {
    /// Create a new Trojan outbound handler from proxy config.
    pub fn new(config: &ProxyConfig) -> Result<Self> {
        let password = config.password.as_deref();
        let password = password.context("Trojan: missing 'password'")?;
        Ok(Self {
            name: config.name.clone(),
            password_hash: hex_sha224(password),
            carrier: Carrier::new(Protocol::Trojan, config)?,
            udp: config.udp.unwrap_or(false),
        })
    }
}

#[async_trait]
impl OutboundHandler for TrojanOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto(&self) -> &str {
        // mihomo compat: AdapterType.String() == "Trojan" (adapters.go:206).
        "Trojan"
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    fn handshake(&self) -> Handshake {
        // mihomo compat: trojan.go StreamConnContext calls
        // `trojan.WriteHeader` while dialing, ahead of any payload.
        Handshake::AtDial
    }

    async fn connect_stream(
        &self,
        target: &Address,
        dns: &DnsResolver,
    ) -> Result<Box<dyn ProxyStream>> {
        let stream = self.carrier.connect(dns).await?;
        let header = encode_request(&self.password_hash, CMD_TCP, target);
        Ok(Box::new(TrojanStream::new(stream, header)))
    }

    async fn connect_datagram(
        &self,
        target: &Address,
        dns: Arc<DnsResolver>,
    ) -> Result<Box<dyn OutboundPacketConn>> {
        if !self.udp {
            anyhow::bail!("Trojan: UDP is disabled");
        }
        let stream = self.carrier.connect(&dns).await?;
        let header = encode_request(&self.password_hash, CMD_UDP, target);
        Ok(Box::new(StreamPacketConn::new(
            TrojanStream::new(stream, header),
            TrojanPackets,
            target.clone(),
        )))
    }
}
