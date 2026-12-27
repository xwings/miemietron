//! ShadowsocksR (SSR) protocol adapter.
//!
//! SSR extends Shadowsocks with:
//! - Stream ciphers (AES-CFB, ChaCha20, RC4-MD5) instead of AEAD.
//! - Protocol plugins (auth_aes128, auth_chain, origin) for anti-detection.
//! - Obfuscation plugins (plain, http_simple, tls1.2_ticket_auth) to disguise traffic.
//!
//! Data flow:
//!   TCP connect -> obfs plugin -> stream cipher (IV + encrypt) -> protocol plugin -> relay
//!
//! The SSR address header is the same format as Shadowsocks:
//!   [addr_type(1)][addr_data][port(2 big-endian)]

pub mod obfs;
pub mod protocol;
pub mod stream;

use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use tokio::net::TcpStream;
use tracing::{debug, info};

use crate::common::addr::Address;
use crate::config::proxy::ProxyConfig;
use crate::dns::DnsResolver;
use crate::proxy::shadowsocks::aead::encode_address;
use crate::proxy::{dial_server, OutboundHandler, ProxyStream, Unsupported};
use crate::transport::tcp::ConnectOpts;

use obfs::{SsrObfs, SsrObfsStream};
use protocol::{SsrProtocol, SsrProtocolStream};
use stream::{SsrCipher, SsrStream};

/// ShadowsocksR outbound handler.
pub struct SsrOutbound {
    name: String,
    server: String,
    port: u16,
    cipher: SsrCipher,
    password: String,
    obfs: SsrObfs,
    obfs_param: String,
    protocol: SsrProtocol,
    protocol_param: String,
    udp: bool,
    connect_opts: ConnectOpts,
}

impl SsrOutbound {
    /// Create a new SSR outbound handler from a proxy config.
    pub fn from_config(config: &ProxyConfig) -> Result<Self> {
        let server = config
            .server
            .clone()
            .ok_or_else(|| anyhow!("ssr: missing server address"))?;
        let port = config
            .port
            .ok_or_else(|| anyhow!("ssr: missing server port"))?;
        let cipher_name = config
            .cipher
            .as_deref()
            .ok_or_else(|| anyhow!("ssr: missing cipher"))?;
        let password = config
            .password
            .clone()
            .ok_or_else(|| anyhow!("ssr: missing password"))?;

        let cipher = SsrCipher::from_name(cipher_name)
            .ok_or_else(|| Unsupported(format!("ssr: unsupported cipher '{cipher_name}'")))?;

        let option = |name| config.option::<String>(name);
        let obfs_name = option("obfs")?.unwrap_or_else(|| "plain".to_string());
        // mihomo compat: obfs.PickObfs returns "Obfs <name> not supported" for
        // unknown names, wrapped by NewShadowSocksR as
        // "ssr <addr> initialize obfs error: ...". Unknown -> reject.
        let obfs = SsrObfs::from_name(&obfs_name).ok_or_else(|| {
            anyhow!("ssr {server}:{port} initialize obfs error: Obfs {obfs_name} not supported")
        })?;
        // Recognized but unimplemented obfs must FAIL LOUD at load, never
        // silently degrade to plain (CLAUDE.md "never silent fallback").
        if !obfs.is_implemented() {
            let obfs = obfs.as_str();
            bail!(Unsupported(format!(
                "ssr {server}:{port} obfs {obfs} not supported"
            )));
        }

        let obfs_param = option("obfs-param")?.unwrap_or_default();

        let protocol_name = option("protocol")?.unwrap_or_else(|| "origin".to_string());
        // mihomo compat: protocol.PickProtocol returns
        // "protocol <name> not supported" for unknown names, wrapped by
        // NewShadowSocksR as "ssr <addr> initialize protocol error: ...".
        let protocol = SsrProtocol::from_name(&protocol_name).ok_or_else(|| {
            anyhow!(
                "ssr {server}:{port} initialize protocol error: protocol {protocol_name} not supported"
            )
        })?;
        // Recognized but unimplemented protocols must FAIL LOUD at load, never
        // silently degrade to origin passthrough.
        if !protocol.is_implemented() {
            let protocol = protocol.as_str();
            bail!(Unsupported(format!(
                "ssr {server}:{port} protocol {protocol} not supported"
            )));
        }

        let protocol_param = option("protocol-param")?.unwrap_or_default();

        let udp = config.udp.unwrap_or(false);

        let connect_opts = ConnectOpts::from_proxy_config(config);

        info!(
            "SSR proxy '{}': {}:{} cipher={} obfs={} protocol={} udp={}",
            config.name, server, port, cipher_name, obfs_name, protocol_name, udp
        );

        Ok(Self {
            name: config.name.clone(),
            server,
            port,
            cipher,
            password,
            obfs,
            obfs_param,
            protocol,
            protocol_param,
            udp,
            connect_opts,
        })
    }

    /// Establish a raw TCP connection to the SSR server.
    async fn connect_to_server(&self, dns: &DnsResolver) -> Result<TcpStream> {
        debug!("ssr: connecting to server {}:{}", self.server, self.port);
        dial_server(&self.server, self.port, dns, &self.connect_opts).await
    }
}

#[async_trait]
impl OutboundHandler for SsrOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto(&self) -> &str {
        "ShadowsocksR"
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    async fn connect_stream(
        &self,
        target: &Address,
        dns: &DnsResolver,
    ) -> Result<Box<dyn ProxyStream>> {
        debug!(
            "ssr: connect_stream to {} via {}:{}",
            target, self.server, self.port
        );

        // 1. TCP connect to the SSR server.
        let tcp_stream = self.connect_to_server(dns).await?;

        // 2. Wrap in stream cipher (handles IV send/receive + encryption).
        let cipher_stream = SsrStream::new(tcp_stream, self.cipher, &self.password);

        // 3. Wrap in protocol plugin (origin = passthrough, others = stub).
        let protocol_stream =
            SsrProtocolStream::new(cipher_stream, self.protocol, &self.protocol_param);

        // 4. Wrap in obfuscation plugin.
        let obfs_stream = SsrObfsStream::new(protocol_stream, self.obfs, &self.obfs_param);

        // 5. Send the target address header through the wrapped stream.
        //    The SS/SSR server expects the first payload to be the address header.
        let addr_header = encode_address(target);
        use tokio::io::AsyncWriteExt;
        let mut stream = obfs_stream;
        stream
            .write_all(&addr_header)
            .await
            .map_err(|e| anyhow!("ssr: failed to send address header: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| anyhow!("ssr: failed to flush address header: {e}"))?;

        Ok(Box::new(stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE: &str = "server: 1.2.3.4, cipher: rc4-md5";

    fn load(options: &str) -> Result<SsrOutbound> {
        let node = format!("{{name: n, type: ssr, port: 8388, password: p, {options}}}");
        SsrOutbound::from_config(&crate::config::yaml::parse(&node).unwrap())
    }

    fn load_error(options: &str) -> String {
        match load(options) {
            Ok(_) => panic!("{options} must not load"),
            Err(e) => e.to_string(),
        }
    }

    /// mihomo compat: the errors of PickObfs and PickProtocol. A parameter has
    /// to be a string (structure.go decodeString), even if nothing here uses it.
    #[test]
    fn options_that_make_no_sense_are_refused() {
        for (options, expected) in [
            ("cipher: rc4-md5", "ssr: missing server address"),
            ("server: 1.2.3.4", "ssr: missing cipher"),
            (
                "server: 1.2.3.4, cipher: blowfish-cfb",
                "ssr: unsupported cipher 'blowfish-cfb'",
            ),
            (
                "server: 1.2.3.4, cipher: rc4-md5, obfs: x",
                "ssr 1.2.3.4:8388 initialize obfs error: Obfs x not supported",
            ),
            (
                "server: 1.2.3.4, cipher: rc4-md5, protocol: x",
                "ssr 1.2.3.4:8388 initialize protocol error: protocol x not supported",
            ),
            (
                "server: 1.2.3.4, cipher: rc4-md5, obfs-param: [x]",
                "'obfs-param'",
            ),
            (
                "server: 1.2.3.4, cipher: rc4-md5, protocol-param: [x]",
                "'protocol-param'",
            ),
        ] {
            assert_eq!(load_error(options), expected);
        }
    }

    #[test]
    fn plain_and_origin_are_the_defaults() {
        for options in [
            "",
            "obfs: '', protocol: ''",
            "obfs: plain, protocol: origin",
        ] {
            let node = load(&format!("{NODE}, {options}")).expect(options);
            assert_eq!(node.obfs, SsrObfs::Plain, "{options}");
            assert_eq!(node.protocol, SsrProtocol::Origin, "{options}");
        }
    }

    /// The others that mihomo knows are not implemented: such a node must not
    /// load, least of all as `plain` or `origin`.
    #[test]
    fn nothing_but_plain_and_origin_loads() {
        for (option, name) in [
            ("obfs", "http_simple"),
            ("obfs", "http-simple"),
            ("obfs", "http_post"),
            ("obfs", "random_head"),
            ("obfs", "tls1.2_ticket_auth"),
            ("obfs", "tls1.2_ticket_fastauth"),
            ("protocol", "auth_sha1_v4"),
            ("protocol", "auth_aes128_md5"),
            ("protocol", "auth_aes128_sha1"),
            ("protocol", "auth_chain_a"),
            ("protocol", "auth_chain_b"),
        ] {
            let error = load_error(&format!("{NODE}, {option}: {name}"));
            // The error has the name that mihomo knows.
            let name = name.replace('-', "_");
            assert_eq!(
                error,
                format!("ssr 1.2.3.4:8388 {option} {name} not supported")
            );
        }
    }
}
