pub mod crypto;
pub mod header;
mod packet;

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use async_trait::async_trait;
use tracing::warn;

use crate::common::addr::Address;
use crate::config::proxy::ProxyConfig;
use crate::dns::DnsResolver;
use crate::proxy::carrier::{Carrier, Protocol};
use crate::proxy::datagrams::{packet_addr, StreamPacketConn, Xudp};
use crate::proxy::{Handshake, OutboundHandler, OutboundPacketConn, ProxyStream};

use super::vless::header::user_id;
use crypto::VmessStream;
use header::{
    encode_request_header, VmessSecurity, CMD_MUX, CMD_TCP, CMD_UDP, OPT_AUTHENTICATED_LENGTH,
    OPT_GLOBAL_PADDING,
};
use packet::{PacketAddr, Plain};

/// How datagrams travel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PacketEncoding {
    /// All to the destination of the first.
    Plain,
    PacketAddr,
    Xudp,
}

/// VMess outbound proxy handler.
///
/// Supports alterId=0 (AEAD mode) which is the standard for modern VMess
/// deployments. Legacy non-AEAD mode (alterId > 0) is not supported and
/// will log a warning, falling back to AEAD mode.
pub struct VmessOutbound {
    name: String,
    uuid: [u8; 16],
    security: VmessSecurity,
    extra_options: u8,
    carrier: Carrier,
    udp: bool,
    packet_encoding: PacketEncoding,
}

impl VmessOutbound {
    /// Create a new VMess outbound handler from proxy config.
    pub fn new(config: &ProxyConfig) -> Result<Self> {
        let uuid = user_id(config.uuid.as_deref().context("VMess: missing 'uuid'")?);

        // Check alterId -- we only support 0 (AEAD mode).
        let alter_id = config.alter_id.unwrap_or(0);
        if alter_id != 0 {
            warn!(
                "VMess [{}]: alterId={} is not supported (only 0/AEAD mode). \
                 Falling back to AEAD mode.",
                config.name, alter_id
            );
        }

        let security = VmessSecurity::from_config(config.cipher.as_deref().unwrap_or("auto"))?;
        let mut extra_options = 0;
        for (name, option) in [
            ("global-padding", OPT_GLOBAL_PADDING),
            ("authenticated-length", OPT_AUTHENTICATED_LENGTH),
        ] {
            if config.option(name)?.unwrap_or(false) {
                extra_options |= option;
            }
        }

        // mihomo compat: adapter/outbound/vmess.go NewVmess — unlike VLESS it
        // sends datagrams to a single destination if it is not told otherwise.
        let encoding = config.packet_encoding.as_deref();
        let packet_encoding = if encoding == Some("xudp") || config.xudp == Some(true) {
            PacketEncoding::Xudp
        } else if matches!(encoding, Some("packetaddr" | "packet"))
            || config.packet_addr == Some(true)
        {
            PacketEncoding::PacketAddr
        } else {
            PacketEncoding::Plain
        };

        Ok(Self {
            name: config.name.clone(),
            uuid,
            security,
            extra_options,
            carrier: Carrier::new(Protocol::Vmess, config)?,
            udp: config.udp.unwrap_or(false),
            packet_encoding,
        })
    }

    /// Encode the VMess request header and wrap a transport stream into
    /// an encrypted VmessStream.
    fn wrap_vmess<T>(&self, transport: T, cmd: u8, target: Option<&Address>) -> VmessStream<T> {
        let extra = self.extra_options;
        let request = encode_request_header(&self.uuid, cmd, self.security, extra, target);
        VmessStream::new(transport, request)
    }
}

#[async_trait]
impl OutboundHandler for VmessOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto(&self) -> &str {
        // mihomo compat: AdapterType.String() == "Vmess" (adapters.go:201).
        "Vmess"
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    fn handshake(&self) -> Handshake {
        // mihomo compat: sing-vmess's client conn reports `NeedHandshake`
        // until its request is written, which the tunnel forces.
        Handshake::WithEarlyData
    }

    async fn connect_stream(
        &self,
        target: &Address,
        dns: &DnsResolver,
    ) -> Result<Box<dyn ProxyStream>> {
        let stream = self.carrier.connect(dns).await?;
        Ok(Box::new(self.wrap_vmess(stream, CMD_TCP, Some(target))))
    }

    async fn connect_datagram(
        &self,
        target: &Address,
        dns: Arc<DnsResolver>,
    ) -> Result<Box<dyn OutboundPacketConn>> {
        self.connect_datagram_from(None, target, dns).await
    }

    async fn connect_datagram_from(
        &self,
        source: Option<SocketAddr>,
        target: &Address,
        dns: Arc<DnsResolver>,
    ) -> Result<Box<dyn OutboundPacketConn>> {
        if !self.udp {
            anyhow::bail!("VMess: UDP is disabled");
        }
        let stream = self.carrier.connect(&dns).await?;
        let first = target.clone();
        Ok(match self.packet_encoding {
            PacketEncoding::Plain => {
                let stream = self.wrap_vmess(stream, CMD_UDP, Some(target));
                Box::new(StreamPacketConn::new(stream, Plain(first.clone()), first))
            }
            PacketEncoding::PacketAddr => {
                let destination = packet_addr::destination();
                let stream = self.wrap_vmess(stream, CMD_UDP, Some(&destination));
                Box::new(StreamPacketConn::new(stream, PacketAddr, first))
            }
            PacketEncoding::Xudp => {
                let stream = self.wrap_vmess(stream, CMD_MUX, None);
                Box::new(StreamPacketConn::new(stream, Xudp::new(source), first))
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// mihomo compat: adapter/outbound/vmess.go NewVmess.
    #[test]
    fn the_packet_encoding_follows_the_options() {
        let encoding = |encoding: Option<&str>, xudp, packet_addr| {
            let node = "{name: n, type: vmess, server: 1.2.3.4, port: 443, uuid: u}";
            let mut config: ProxyConfig = serde_yaml::from_str(node).unwrap();
            config.packet_encoding = encoding.map(str::to_string);
            (config.xudp, config.packet_addr) = (xudp, packet_addr);
            VmessOutbound::new(&config).unwrap().packet_encoding
        };
        assert_eq!(encoding(None, None, None), PacketEncoding::Plain);
        assert_eq!(encoding(Some("other"), None, None), PacketEncoding::Plain);
        for (name, xudp, packet_addr) in [
            (Some("packetaddr"), None, None),
            (Some("packet"), None, None),
            (None, None, Some(true)),
        ] {
            assert_eq!(
                encoding(name, xudp, packet_addr),
                PacketEncoding::PacketAddr
            );
        }
        for (name, xudp, packet_addr) in [
            (Some("xudp"), None, None),
            (Some("xudp"), None, Some(true)),
            (Some("packetaddr"), Some(true), None),
            (None, Some(true), Some(true)),
        ] {
            assert_eq!(encoding(name, xudp, packet_addr), PacketEncoding::Xudp);
        }
    }

    #[test]
    fn a_node_needs_a_server_and_a_uuid() {
        let load = |options: &str| {
            let node = format!("{{name: n, type: vmess, port: 443, {options}}}");
            VmessOutbound::new(&serde_yaml::from_str(&node).unwrap())
        };
        for (options, missing) in [("uuid: u", "server"), ("server: 1.2.3.4", "uuid")] {
            let error = load(options).err().unwrap().to_string();
            assert_eq!(error, format!("VMess: missing '{missing}'"));
        }
        let node = load("server: 1.2.3.4, uuid: 12345678-1234-1234-1234-123456789abc").unwrap();
        assert_eq!(hex::encode(node.uuid), "12345678123412341234123456789abc");
    }
}
