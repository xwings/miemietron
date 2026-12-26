pub mod header;
mod packet;

use anyhow::{Context, Result};
use async_trait::async_trait;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::common::addr::Address;
use crate::config::proxy::ProxyConfig;
use crate::dns::DnsResolver;
use crate::proxy::carrier::{Carrier, Protocol};
use crate::proxy::datagrams::{packet_addr, StreamPacketConn, Xudp};
use crate::proxy::{Handshake, OutboundHandler, OutboundPacketConn, ProxyStream};

use header::{encode_request_with_flow, user_id, VlessStream, CMD_MUX, CMD_TCP, CMD_UDP};
use packet::PacketAddr;

/// VLESS outbound proxy handler.
pub struct VlessOutbound {
    name: String,
    uuid: [u8; 16],
    carrier: Carrier,
    udp: bool,
    /// Datagrams travel in XUDP frames, not as `packetaddr` has them.
    is_xudp: bool,
}

impl VlessOutbound {
    /// Create a new VLESS outbound handler from proxy config.
    pub fn new(config: &ProxyConfig) -> Result<Self> {
        let uuid = user_id(config.uuid.as_deref().context("VLESS: missing 'uuid'")?);
        // mihomo compat: adapter/outbound/vless.go NewVless — it is XUDP unless
        // the config says otherwise.
        let is_xudp = match config.packet_encoding.as_deref() {
            Some("packetaddr" | "packet") => false,
            _ => config.packet_addr != Some(true) || config.xudp == Some(true),
        };
        Ok(Self {
            name: config.name.clone(),
            uuid,
            carrier: Carrier::new(Protocol::Vless, config)?,
            udp: config.udp.unwrap_or(false),
            is_xudp,
        })
    }
}

#[async_trait]
impl OutboundHandler for VlessOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto(&self) -> &str {
        // mihomo compat: AdapterType.String() == "Vless" (adapters.go).
        "Vless"
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    fn handshake(&self) -> Handshake {
        // mihomo compat: transport/vless/conn.go `NeedHandshake` — the
        // request goes out with the first write, which the tunnel forces.
        Handshake::WithEarlyData
    }

    async fn connect_stream(
        &self,
        target: &Address,
        dns: &DnsResolver,
    ) -> Result<Box<dyn ProxyStream>> {
        let stream = self.carrier.connect(dns).await?;
        let header = encode_request_with_flow(&self.uuid, CMD_TCP, Some(target), None);
        Ok(Box::new(VlessStream::new(stream, header)))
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
            anyhow::bail!("VLESS: UDP is disabled");
        }
        let stream = self.carrier.connect(&dns).await?;
        let request = |cmd, addr| encode_request_with_flow(&self.uuid, cmd, addr, None);
        Ok(if self.is_xudp {
            let stream = VlessStream::new(stream, request(CMD_MUX, None));
            Box::new(StreamPacketConn::new(
                stream,
                Xudp::new(source),
                target.clone(),
            ))
        } else {
            let destination = packet_addr::destination();
            let stream = VlessStream::new(stream, request(CMD_UDP, Some(&destination)));
            Box::new(StreamPacketConn::new(stream, PacketAddr, target.clone()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn udp_connect_uses_datagram_command_and_honors_disabled_flag() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config: ProxyConfig = serde_yaml::from_str(&format!(
            "name: udp\ntype: vless\nserver: 127.0.0.1\nport: {}\nuuid: 11111111-2222-3333-4444-555555555555\nudp: false\n",
            listener.local_addr().unwrap().port()
        )).unwrap();
        let target = Address::ip("1.2.3.4:443".parse().unwrap());
        let dns = Arc::new(
            DnsResolver::new(&crate::config::DnsConfig::default())
                .await
                .unwrap(),
        );
        assert!(VlessOutbound::new(&config)
            .unwrap()
            .connect_datagram(&target, dns.clone())
            .await
            .is_err());

        config.udp = Some(true);
        let peer = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            // No addons, mux, and a frame.
            let mut request = [0; 37];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(
                &request[17..],
                b"\0\x03\0\x0c\0\0\x01\x01\x02\x01\xbb\x01\x01\x02\x03\x04\0\x02hi"
            );
            let answer = b"\0\0\0\x04\0\0\x02\x01\0\x02ok";
            stream.write_all(answer).await.unwrap();
        });
        let packets = VlessOutbound::new(&config)
            .unwrap()
            .connect_datagram(&target, dns)
            .await
            .unwrap();
        packets.send_to(b"hi", &target).await.unwrap();
        let mut buf = [0; 16];
        let (n, from) = packets.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ok");
        assert_eq!(from, target);
        peer.await.unwrap();
    }
}
