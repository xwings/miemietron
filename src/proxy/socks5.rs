//! SOCKS5 proxy outbound handler.
//!
//! Tunnels connections through a remote SOCKS5 proxy server.
//! Supports no-auth and username/password authentication (RFC 1928 / RFC 1929).
//! Optional TLS wrapping for SOCKS5 over TLS.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tracing::debug;

use super::{dial_server, OutboundHandler, OutboundPacketConn, ProxyStream};
use crate::common::addr::{
    decode_socks5, encode_socks5_into, Address, SOCKS5_ATYP_DOMAIN, SOCKS5_ATYP_IPV4,
    SOCKS5_ATYP_IPV6,
};
use crate::config::proxy::ProxyConfig;
use crate::dns::DnsResolver;
use crate::transport::tcp::{self, ConnectOpts};
use crate::transport::tls::{wrap_tls, TlsOptions};

// SOCKS5 constants
const SOCKS5_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_USER_PASS: u8 = 0x02;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const REP_SUCCESS: u8 = 0x00;

pub struct Socks5Outbound {
    name: String,
    server: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    tls: Option<TlsOptions>,
    udp: bool,
    connect_opts: ConnectOpts,
}

impl Socks5Outbound {
    pub fn from_config(config: &ProxyConfig) -> Result<Self> {
        let server = config
            .server
            .as_ref()
            .ok_or_else(|| anyhow!("socks5 proxy missing server"))?
            .clone();
        let port = config
            .port
            .ok_or_else(|| anyhow!("socks5 proxy missing port"))?;

        let username = config.option("username")?;
        let password = config.password.clone();
        let has_tls = config.tls == Some(true);
        let tls = has_tls.then(|| TlsOptions::for_node(config)).transpose()?;

        Ok(Self {
            name: config.name.clone(),
            server,
            port,
            username,
            password,
            tls,
            udp: config.udp.unwrap_or(false),
            connect_opts: ConnectOpts::from_proxy_config(config),
        })
    }

    /// Connect to the server and ask it for `command`. Returns the connection,
    /// the server's address and the one it named in its answer.
    async fn request(
        &self,
        command: u8,
        target: &Address,
        dns: &DnsResolver,
    ) -> Result<(Box<dyn ProxyStream>, SocketAddr, Address)> {
        let stream = dial_server(&self.server, self.port, dns, &self.connect_opts).await?;
        let server = stream.peer_addr()?;
        debug!("SOCKS5 connected to {}:{}", self.server, self.port);

        let mut stream: Box<dyn ProxyStream> = match &self.tls {
            Some(tls) => Box::new(wrap_tls(stream, tls).await?),
            None => Box::new(stream),
        };
        let bound = self.handshake(&mut stream, command, target).await?;
        Ok((stream, server, bound))
    }

    /// mihomo compat: transport/socks5/socks5.go ClientHandshake.
    async fn handshake(
        &self,
        stream: &mut Box<dyn ProxyStream>,
        command: u8,
        target: &Address,
    ) -> Result<Address> {
        let has_auth = self.username.is_some();
        if has_auth {
            // Offer both no-auth and user/pass
            stream
                .write_all(&[SOCKS5_VERSION, 2, AUTH_NONE, AUTH_USER_PASS])
                .await?;
        } else {
            stream.write_all(&[SOCKS5_VERSION, 1, AUTH_NONE]).await?;
        }
        stream.flush().await?;

        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await?;

        if resp[0] != SOCKS5_VERSION {
            return Err(anyhow!(
                "SOCKS5 server returned invalid version: {}",
                resp[0]
            ));
        }

        match resp[1] {
            AUTH_NONE => {} // No auth needed
            AUTH_USER_PASS => {
                // RFC 1929 sub-negotiation
                let user = self
                    .username
                    .as_ref()
                    .ok_or_else(|| anyhow!("SOCKS5 server requires auth but no username set"))?;
                let pass = self.password.as_deref().unwrap_or("");

                let mut auth_req = Vec::with_capacity(3 + user.len() + pass.len());
                auth_req.push(0x01); // sub-negotiation version
                auth_req.push(user.len() as u8);
                auth_req.extend_from_slice(user.as_bytes());
                auth_req.push(pass.len() as u8);
                auth_req.extend_from_slice(pass.as_bytes());

                stream.write_all(&auth_req).await?;
                stream.flush().await?;

                let mut auth_resp = [0u8; 2];
                stream.read_exact(&mut auth_resp).await?;
                if auth_resp[1] != 0x00 {
                    return Err(anyhow!(
                        "SOCKS5 authentication failed (status: {})",
                        auth_resp[1]
                    ));
                }
            }
            AUTH_NO_ACCEPTABLE => {
                return Err(anyhow!("SOCKS5 server: no acceptable auth methods"));
            }
            other => {
                return Err(anyhow!(
                    "SOCKS5 server chose unsupported auth method: {other}"
                ));
            }
        }

        let mut request = Vec::with_capacity(64);
        request.extend_from_slice(&[SOCKS5_VERSION, command, 0x00]); // ver, cmd, rsv
        encode_socks5_into(target, &mut request);
        stream.write_all(&request).await?;
        stream.flush().await?;

        let mut reply_head = [0u8; 3];
        stream.read_exact(&mut reply_head).await?;

        if reply_head[0] != SOCKS5_VERSION {
            return Err(anyhow!("SOCKS5 reply invalid version: {}", reply_head[0]));
        }
        if reply_head[1] != REP_SUCCESS {
            return Err(anyhow!(
                "SOCKS5 command {command} failed with reply code: {}",
                reply_head[1]
            ));
        }

        // The address has to be read even if nobody needs it.
        let mut bound = vec![0; 2];
        stream.read_exact(&mut bound).await?;
        let len = match bound[0] {
            SOCKS5_ATYP_IPV4 => 1 + 4 + 2,
            SOCKS5_ATYP_IPV6 => 1 + 16 + 2,
            SOCKS5_ATYP_DOMAIN => 1 + 1 + usize::from(bound[1]) + 2,
            other => return Err(anyhow!("SOCKS5 reply has unknown ATYP: {other}")),
        };
        bound.resize(len, 0);
        stream.read_exact(&mut bound[2..]).await?;
        Ok(decode_socks5(&bound)?.0)
    }
}

#[async_trait]
impl OutboundHandler for Socks5Outbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto(&self) -> &str {
        "Socks5"
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    async fn connect_stream(
        &self,
        target: &Address,
        dns: &DnsResolver,
    ) -> Result<Box<dyn ProxyStream>> {
        let (stream, ..) = self.request(CMD_CONNECT, target, dns).await?;
        debug!(
            "SOCKS5 tunnel established through {}:{} to {target}",
            self.server, self.port
        );
        Ok(stream)
    }

    /// mihomo compat: adapter/outbound/socks5.go ListenPacketContext.
    async fn connect_datagram(
        &self,
        _target: &Address,
        dns: Arc<DnsResolver>,
    ) -> Result<Box<dyn OutboundPacketConn>> {
        if !self.udp {
            bail!("SOCKS5: UDP is disabled");
        }
        // The address the datagrams will come from is not known.
        let any = Address::ip(([0, 0, 0, 0], 0).into());
        let (control, server, bound) = self.request(CMD_UDP_ASSOCIATE, &any, &dns).await?;
        let Address::Ip(mut relay) = bound else {
            bail!("invalid UDP bind address");
        };
        if relay.ip().is_unspecified() {
            relay.set_ip(server.ip());
        }
        Ok(Box::new(Socks5PacketConn {
            socket: tcp::udp_socket(relay.ip(), &self.connect_opts)?,
            relay,
            control: Mutex::new(control),
        }))
    }
}

/// The datagrams of one client socket through a server.
struct Socks5PacketConn {
    socket: UdpSocket,
    /// Where the server takes them.
    relay: SocketAddr,
    /// The session ends with this connection, RFC 1928 section 7.
    control: Mutex<Box<dyn ProxyStream>>,
}

impl Socks5PacketConn {
    /// The next datagram. One that makes no sense or is a fragment is ignored.
    async fn next(&self, buf: &mut [u8]) -> Result<(usize, Address)> {
        loop {
            let (len, _) = self.socket.recv_from(buf).await?;
            let Some(address) = buf[..len].strip_prefix(&[0, 0, 0]) else {
                continue;
            };
            if let Ok((from, address)) = decode_socks5(address) {
                let header = 3 + address;
                buf.copy_within(header..len, 0);
                return Ok((len - header, from));
            }
        }
    }

    /// Wait for the end of the session.
    async fn end(&self) -> Result<()> {
        let mut control = self.control.lock().await;
        while control.read(&mut [0; 64]).await? > 0 {}
        Ok(())
    }
}

#[async_trait]
impl OutboundPacketConn for Socks5PacketConn {
    async fn send_to(&self, data: &[u8], target: &Address) -> Result<usize> {
        let mut datagram = Vec::with_capacity(3 + 19 + data.len());
        datagram.extend_from_slice(&[0, 0, 0]);
        encode_socks5_into(target, &mut datagram);
        datagram.extend_from_slice(data);
        self.socket.send_to(&datagram, self.relay).await?;
        Ok(data.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Address)> {
        tokio::select! {
            datagram = self.next(buf) => datagram,
            end = self.end() => {
                end?;
                bail!("the SOCKS5 server ended the UDP association")
            }
        }
    }

    async fn close(&self) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::timeout;

    /// A server that lets the client in with a password and answers its
    /// request with `reply`. Returns the request.
    async fn serve(listener: &TcpListener, reply: &[u8]) -> (TcpStream, Vec<u8>) {
        let accepted = timeout(Duration::from_secs(5), listener.accept()).await;
        let (mut stream, _) = accepted.expect("a client").unwrap();
        for (asked, answer) in [
            (&b"\x05\x02\0\x02"[..], &b"\x05\x02"[..]),
            (b"\x01\x04user\x04word", b"\x01\0"),
        ] {
            let mut buf = vec![0; asked.len()];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, asked);
            stream.write_all(answer).await.unwrap();
        }
        let mut request = vec![0; 10];
        stream.read_exact(&mut request).await.unwrap();
        stream.write_all(reply).await.unwrap();
        (stream, request)
    }

    /// Regression: datagrams were lost, whatever `udp` said.
    #[tokio::test]
    async fn datagrams_go_through_an_association() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let config = format!(
            "{{name: s, type: socks5, server: 127.0.0.1, port: {port}, username: user, password: word, udp: true}}"
        );
        let config = crate::config::yaml::parse(&config).unwrap();
        let node = Socks5Outbound::from_config(&config).unwrap();
        let dns = Arc::new(DnsResolver::new(&Default::default()).await.unwrap());
        let target = Address::ip("8.8.8.8:53".parse().unwrap());

        // The relay is where the server is unless it says otherwise.
        let mut reply = b"\x05\0\0\x01\0\0\0\0".to_vec();
        reply.extend_from_slice(&relay.local_addr().unwrap().port().to_be_bytes());
        let (session, (control, request)) = tokio::join!(
            node.connect_datagram(&target, dns.clone()),
            serve(&listener, &reply)
        );
        let session = session.unwrap();
        assert_eq!(request, b"\x05\x03\0\x01\0\0\0\0\0\0");

        session.send_to(b"hello", &target).await.unwrap();
        let mut buf = [0; 64];
        let arrived = timeout(Duration::from_secs(5), relay.recv_from(&mut buf)).await;
        let (len, client) = arrived.expect("a datagram").unwrap();
        assert_eq!(&buf[..len], b"\0\0\0\x01\x08\x08\x08\x08\0\x35hello");

        for nonsense in [
            &b"\0\0\x01\x01\x08\x08\x08\x08\0\x35fragment"[..],
            b"\0\0\0\x09",
            b"\0\0",
        ] {
            relay.send_to(nonsense, client).await.unwrap();
        }
        let answer = b"\0\0\0\x01\x09\x09\x09\x09\0\x35answer";
        relay.send_to(answer, client).await.unwrap();
        let (len, from) = session.recv_from(&mut buf).await.unwrap();
        assert_eq!(
            (&buf[..len], &*from.to_string()),
            (&b"answer"[..], "9.9.9.9:53")
        );

        drop(control);
        let end = timeout(Duration::from_secs(5), session.recv_from(&mut buf));
        assert!(end.await.unwrap().is_err());

        let (session, _) = tokio::join!(
            node.connect_datagram(&target, dns),
            serve(&listener, b"\x05\0\0\x03\x09a.example\0\x35")
        );
        assert!(session.is_err());
    }

    #[tokio::test]
    async fn a_refusal_is_an_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let config = format!(
            "{{name: s, type: socks5, server: 127.0.0.1, port: {port}, username: user, password: word}}"
        );
        let config = crate::config::yaml::parse(&config).unwrap();
        let node = Socks5Outbound::from_config(&config).unwrap();
        let dns = DnsResolver::new(&Default::default()).await.unwrap();
        let target = Address::ip("8.8.8.8:53".parse().unwrap());
        for (reply, is_ok) in [
            (&b"\x05\0\0\x03\x09a.example\0\x35"[..], true),
            (b"\x05\0\0\x01\0\0\0\0\0\0", true),
            (b"\x05\x05\0\x01\0\0\0\0\0\0", false),
        ] {
            let (stream, (_control, request)) =
                tokio::join!(node.connect_stream(&target, &dns), serve(&listener, reply));
            assert_eq!(request, b"\x05\x01\0\x01\x08\x08\x08\x08\0\x35");
            assert_eq!(stream.is_ok(), is_ok);
        }
    }
}
