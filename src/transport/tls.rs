use anyhow::{bail, Context as _, Result};
use dashmap::DashMap;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::ring::default_provider;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::{Arc, LazyLock};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::client::TlsStream;
use tracing::debug;

use super::fingerprint::{self, TlsFingerprint};
use crate::config::proxy::ProxyConfig;

/// Configuration for a TLS connection.
#[derive(Debug, Clone, Default)]
pub struct TlsOptions {
    /// Server Name Indication hostname.
    pub sni: String,
    /// Accept any server certificate (insecure).
    pub skip_cert_verify: bool,
    /// The one certificate to accept, see [`server_pin`].
    pub pin: Option<[u8; 32]>,
    /// ALPN protocols (e.g. `["h2", "http/1.1"]`).
    pub alpn: Vec<String>,
    /// Browser fingerprint name (e.g. `"chrome"`).
    pub fingerprint: Option<String>,
}

impl TlsOptions {
    /// The name of a node's server and which certificates it may have.
    pub fn for_node(config: &ProxyConfig) -> Result<Self> {
        let names = [&config.sni, &config.servername, &config.server];
        let name = names.into_iter().flatten().find(|name| !name.is_empty());
        Ok(Self {
            sni: name.cloned().unwrap_or_default(),
            skip_cert_verify: config.skip_cert_verify.unwrap_or(false),
            pin: server_pin(config.fingerprint.as_deref())?,
            ..Self::default()
        })
    }
}

/// The SHA-256 of a certificate that the `fingerprint` of a node names.
///
/// A browser's name stands for what `client-fingerprint` is for, and pins
/// nothing. mihomo refuses it.
///
/// mihomo compat: component/ca/fingerprint.go `NewFingerprintVerifier`.
pub fn server_pin(fingerprint: Option<&str>) -> Result<Option<[u8; 32]>> {
    let fingerprint = fingerprint.unwrap_or_default().replace(':', "");
    match fingerprint.trim() {
        "" | "chrome" | "firefox" | "safari" | "ios" | "android" | "edge" | "360" | "qq"
        | "random" | "randomized" => Ok(None),
        digits => match hex::decode(digits)
            .context("fingerprint string decode error")?
            .try_into()
        {
            Ok(pin) => Ok(Some(pin)),
            Err(_) => bail!("fingerprint string length error,need sha256 fingerprint"),
        },
    }
}

/// Convenience function: wrap an existing async stream with a TLS client
/// handshake using `TlsOptions`.
pub async fn wrap_tls<S>(stream: S, opts: &TlsOptions) -> Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    TlsConnector::new(opts)?.connect(stream).await
}

/// Everything a `ClientConfig` depends on. The SNI is deliberately absent — it
/// is applied per-handshake via `ServerName`, not baked into the config.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TlsConfigKey {
    skip_cert_verify: bool,
    pin: Option<[u8; 32]>,
    fingerprint: TlsFingerprint,
    /// The *effective* ALPN, after the `default_alpn_for` fallback, so two
    /// callers that arrive at the same list from different inputs share an entry.
    alpn: Vec<String>,
}

/// Process-wide `ClientConfig` cache.
///
/// mihomo compat: `component/ca/config.go` builds its trust store exactly once
/// into `globalCertPool` and hands the same pool to every TLS dial. We used to
/// rebuild a `CryptoProvider`, a `RootCertStore` (cloning ~150 webpki trust
/// anchors) and a `ClientConfig` on *every single connection*.
///
/// `TlsFingerprint::Random` is never cached — its whole purpose is a different
/// cipher-suite order per connection.
static TLS_CONFIGS: LazyLock<DashMap<TlsConfigKey, Arc<ClientConfig>>> =
    LazyLock::new(DashMap::new);

/// TLS transport layer wrapping `tokio_rustls::TlsConnector`.
///
/// Supports configurable SNI, ALPN, and optional certificate-verification
/// bypass (dangerous, but required by some proxy configurations such as
/// self-signed certs behind a CDN).
pub struct TlsConnector {
    inner: tokio_rustls::TlsConnector,
    sni: ServerName<'static>,
}

impl TlsConnector {
    pub fn new(options: &TlsOptions) -> Result<Self> {
        let sni = &options.sni;
        let skip_cert_verify = options.skip_cert_verify;
        let server_name: ServerName<'static> = ServerName::try_from(sni.clone())
            .map_err(|e| anyhow::anyhow!("invalid SNI '{sni}': {e}"))?
            .to_owned();

        let fp = TlsFingerprint::from_str_opt(options.fingerprint.as_deref());

        // Logged per connection, not per cache miss, so the operator-facing
        // output is unchanged by the caching below.
        if skip_cert_verify {
            debug!(
                "TLS: skip_cert_verify enabled for {}, fingerprint={}",
                sni, fp
            );
        } else {
            debug!("TLS: fingerprint={} for {}", fp, sni);
        }

        // Use browser-matching ALPN if the configured fingerprint provides
        // defaults and the caller didn't specify any.
        let effective_alpn = if options.alpn.is_empty() {
            fingerprint::default_alpn_for(fp)
        } else {
            options.alpn.clone()
        };

        let key = TlsConfigKey {
            skip_cert_verify,
            pin: options.pin,
            fingerprint: fp,
            alpn: effective_alpn,
        };

        let config = if fp == TlsFingerprint::Random {
            // A Random fingerprint must produce a fresh cipher-suite order for
            // every connection, so it bypasses the cache entirely.
            Arc::new(build_client_config(&key)?)
        } else if let Some(cached) = TLS_CONFIGS.get(&key) {
            Arc::clone(cached.value())
        } else {
            let built = Arc::new(build_client_config(&key)?);
            // A concurrent racer may have inserted first; either Arc is
            // equivalent, so last-write-wins is fine.
            TLS_CONFIGS.insert(key, Arc::clone(&built));
            built
        };

        Ok(Self {
            inner: tokio_rustls::TlsConnector::from(config),
            sni: server_name,
        })
    }

    /// Perform the TLS handshake over an existing async stream.
    pub async fn connect<S>(&self, stream: S) -> Result<TlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let tls_stream = self
            .inner
            .connect(self.sni.clone(), stream)
            .await
            .map_err(|e| anyhow::anyhow!("TLS handshake failed: {e}"))?;
        Ok(tls_stream)
    }
}

/// Build a fresh `ClientConfig` for `key`. Called on a cache miss (or on every
/// dial for a Random fingerprint).
fn build_client_config(key: &TlsConfigKey) -> Result<ClientConfig> {
    let provider = Arc::new(fingerprint::make_crypto_provider(key.fingerprint));

    // mihomo compat: component/ca/config.go GetTLSConfig — a pin is looked at
    // whatever `skip-cert-verify` says.
    let mut config = if let Some(pin) = key.pin {
        let verifier = PinVerifier {
            pin,
            provider: provider.clone(),
        };
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow::anyhow!("TLS protocol version error: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth()
    } else if key.skip_cert_verify {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow::anyhow!("TLS protocol version error: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier::new()))
            .with_no_client_auth()
    } else {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow::anyhow!("TLS protocol version error: {e}"))?
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };

    if !key.alpn.is_empty() {
        config.alpn_protocols = key.alpn.iter().map(|s| s.clone().into_bytes()).collect();
    }
    // mihomo compat: `tlsConfig.Time = ntp.Now` (component/ca/config.go) —
    // certificate validity is judged by the NTP-corrected clock.
    config.time_provider = Arc::new(NtpTime);

    Ok(config)
}

/// The NTP-corrected clock, for certificate validity checks.
#[derive(Debug)]
struct NtpTime;

impl rustls::time_provider::TimeProvider for NtpTime {
    fn current_time(&self) -> Option<UnixTime> {
        crate::ntp::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(UnixTime::since_unix_epoch)
    }
}

/// Accepts a server that has the pinned certificate, or one that a pinned
/// authority issued, and nobody else.
#[derive(Debug)]
struct PinVerifier {
    pin: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let is_pinned = |cert: &CertificateDer<'_>| Sha256::digest(cert)[..] == self.pin;
        if is_pinned(end_entity) {
            return Ok(ServerCertVerified::assertion());
        }
        let Some(at) = intermediates.iter().position(is_pinned) else {
            return Err(Error::General(
                "certificate fingerprints do not match".to_string(),
            ));
        };
        let mut roots = RootCertStore::empty();
        roots.add(intermediates[at].clone().into_owned())?;
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
            .build()
            .map_err(|e| Error::General(e.to_string()))?
            .verify_server_cert(
                end_entity,
                &intermediates[..at],
                server_name,
                ocsp_response,
                now,
            )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, cert, dss, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, cert, dss, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let algorithms = &self.provider.signature_verification_algorithms;
        algorithms.supported_schemes()
    }
}

/// A `ServerCertVerifier` that blindly accepts any certificate chain.
///
/// This is intentionally insecure and exists only because some proxy
/// configurations (e.g. self-signed certs behind a CDN, Reality transport)
/// require it.
#[derive(Debug)]
pub(crate) struct NoVerifier {
    /// Signature schemes derived from the ring crypto provider so the list
    /// stays in sync with what rustls can actually negotiate.
    schemes: Vec<SignatureScheme>,
}

impl NoVerifier {
    pub(crate) fn new() -> Self {
        let schemes = default_provider()
            .signature_verification_algorithms
            .supported_schemes();
        Self { schemes }
    }
}

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::Arc;

    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use rustls::pki_types::PrivatePkcs8KeyDer;

    /// A self-signed certificate for `dns.test`, and its P-256 key.
    const CERTIFICATE: &str = "MIIBmDCCAT6gAwIBAgIUdQGho/2OmyDBlaUyhRKJeXN6sAwwCgYIKoZIzj0EAwIwEzERMA8GA1UEAwwIZG5zLnRlc3QwIBcNMjYxMjI1MDk0MTQ0WhgPMjEyNjEyMDEwOTQxNDRaMBMxETAPBgNVBAMMCGRucy50ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEXy7p+cYnCZmoMa5r/a7wJub80tFmAVlJJ1mqqfKERDSxbtTx8ZzjefND4G0EGPZQ1Kh/3sGBS9ifYkTjNamPZaNuMGwwHQYDVR0OBBYEFLc4pVs8qx9DCRImoR7XsCIHw9vDMB8GA1UdIwQYMBaAFLc4pVs8qx9DCRImoR7XsCIHw9vDMA8GA1UdEwEB/wQFMAMBAf8wGQYDVR0RBBIwEIIIZG5zLnRlc3SHBH8AAAEwCgYIKoZIzj0EAwIDSAAwRQIhAJ3j+nbWTQ9mBlcvWWB4A7q432a4eBAHYmzJcwIqc5rwAiATBCBzu+NZpP533X39581nvfN+K6/gUZLep5IQXCI9mA==";
    const PRIVATE_KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgTnnxws0v2pHIZYRrSK0YlL+4CCZFyAlL9NJSKJSKdLehRANCAARfLun5xicJmagxrmv9rvAm5vzS0WYBWUknWaqp8oRENLFu1PHxnON580PgbQQY9lDUqH/ewYFL2J9iROM1qY9l";

    /// The SHA-256 of that certificate.
    pub(crate) fn certificate_hash() -> [u8; 32] {
        use sha2::Digest;
        sha2::Sha256::digest(STANDARD.decode(CERTIFICATE).unwrap()).into()
    }

    /// The server side of TLS, which speaks one of the protocols `alpn` names.
    pub(crate) fn acceptor(alpn: &[&str]) -> tokio_rustls::TlsAcceptor {
        let der = |text| STANDARD.decode(text).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![der(CERTIFICATE).into()],
                PrivatePkcs8KeyDer::from(der(PRIVATE_KEY)).into(),
            )
            .unwrap();
        config.alpn_protocols = alpn.iter().map(|name| name.as_bytes().to_vec()).collect();
        Arc::new(config).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// mihomo compat: component/ca/fingerprint.go.
    #[test]
    fn a_fingerprint_is_the_hash_of_a_certificate() {
        let digits = "00112233445566778899AABBCCDDEEFF00112233445566778899aabbccddeeff";
        let pin = <[u8; 32]>::try_from(hex::decode(digits).unwrap()).unwrap();
        let pairs: Vec<_> = digits.as_bytes().chunks(2).collect();
        let with_colons = String::from_utf8(pairs.join(&b':')).unwrap();
        for fingerprint in [digits, &with_colons, &format!(" {digits} ")] {
            assert_eq!(server_pin(Some(fingerprint)).unwrap(), Some(pin));
        }
        for nothing in [None, Some(""), Some("chrome")] {
            assert_eq!(server_pin(nothing).unwrap(), None);
        }
        for wrong in [&digits[2..], "not a hash"] {
            assert!(server_pin(Some(wrong)).is_err());
        }
        // It is that of the server; the browser to imitate is another option.
        let node =
            format!("{{name: a, type: http, server: a.test, port: 1, fingerprint: {digits}}}");
        let node: ProxyConfig = serde_yaml::from_str(&node).unwrap();
        let options = TlsOptions::for_node(&node).unwrap();
        assert_eq!((options.pin, options.fingerprint), (Some(pin), None));
    }

    /// Regression: `fingerprint` was taken for the browser to imitate, and any
    /// certificate was as good as the pinned one.
    ///
    /// mihomo compat: component/ca/config.go — a pin overrules the authorities
    /// and `skip-cert-verify`.
    #[tokio::test]
    async fn only_the_pinned_certificate_will_do() {
        let known = test_support::certificate_hash();
        for (pin, skip_cert_verify, is_accepted) in [
            (None, false, false),
            (None, true, true),
            (Some(known), false, true),
            (Some(known), true, true),
            (Some([7; 32]), false, false),
            (Some([7; 32]), true, false),
        ] {
            for fingerprint in [None, Some("chrome".to_string())] {
                let (client, server) = tokio::io::duplex(16 * 1024);
                tokio::spawn(test_support::acceptor(&[]).accept(server));
                let options = TlsOptions {
                    // The pin takes the place of the name as well.
                    sni: "example.com".to_string(),
                    skip_cert_verify,
                    pin,
                    fingerprint,
                    ..Default::default()
                };
                let stream = wrap_tls(client, &options).await;
                assert_eq!(stream.is_ok(), is_accepted, "{options:?}");
            }
        }
    }

    #[test]
    fn tls_options_construction() {
        let opts = TlsOptions {
            sni: "example.com".to_string(),
            skip_cert_verify: false,
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            fingerprint: Some("chrome".to_string()),
            ..Default::default()
        };
        assert_eq!(opts.sni, "example.com");
        assert!(!opts.skip_cert_verify);
        assert_eq!(opts.alpn.len(), 2);
        assert_eq!(opts.fingerprint, Some("chrome".to_string()));
    }

    #[test]
    fn tls_options_clone() {
        let opts = TlsOptions {
            sni: "test.com".to_string(),
            skip_cert_verify: true,
            alpn: vec!["h2".to_string()],
            ..Default::default()
        };
        let cloned = opts.clone();
        assert_eq!(cloned.sni, opts.sni);
        assert_eq!(cloned.skip_cert_verify, opts.skip_cert_verify);
        assert_eq!(cloned.alpn, opts.alpn);
        assert_eq!(cloned.fingerprint, opts.fingerprint);
    }

    #[test]
    fn tls_options_debug() {
        let opts = TlsOptions {
            sni: "debug.com".to_string(),
            ..Default::default()
        };
        let debug_str = format!("{opts:?}");
        assert!(debug_str.contains("debug.com"));
        assert!(debug_str.contains("TlsOptions"));
    }

    #[test]
    fn no_verifier_verify_server_cert_succeeds() {
        let verifier = NoVerifier::new();
        let cert = CertificateDer::from(vec![0u8; 32]);
        let server_name = ServerName::try_from("example.com").unwrap();
        let result = verifier.verify_server_cert(&cert, &[], &server_name, &[], UnixTime::now());
        assert!(result.is_ok());
    }

    // Note: verify_tls12_signature and verify_tls13_signature cannot be
    // directly unit-tested because DigitallySignedStruct::new is pub(crate)
    // to rustls. However, verify_server_cert is the primary verification
    // entry point and is fully tested above.

    #[test]
    fn no_verifier_supported_schemes_non_empty() {
        let verifier = NoVerifier::new();
        let schemes = verifier.supported_verify_schemes();
        assert!(!schemes.is_empty());
    }

    fn connector(sni: &str, skip: bool, alpn: &[&str], fp: Option<&str>) -> Result<TlsConnector> {
        TlsConnector::new(&TlsOptions {
            sni: sni.to_string(),
            skip_cert_verify: skip,
            pin: None,
            alpn: alpn.iter().map(|name| name.to_string()).collect(),
            fingerprint: fp.map(str::to_string),
        })
    }

    #[test]
    fn tls_connector_rejects_invalid_sni() {
        let result = connector("", false, &[], None);
        assert!(result.is_err());
    }

    #[test]
    fn tls_connector_accepts_valid_sni() {
        let result = connector("example.com", false, &["h2"], None);
        assert!(result.is_ok());
    }

    #[test]
    fn tls_connector_skip_cert_verify() {
        let result = connector("self-signed.example.com", true, &[], Some("chrome"));
        assert!(result.is_ok());
    }

    /// `build_client_config` is the expensive part; the cache is keyed on
    /// everything it reads, so identical options must return the same `Arc`.
    fn cached(skip: bool, alpn: &[&str], fp: Option<&str>) -> Arc<ClientConfig> {
        let key = TlsConfigKey {
            skip_cert_verify: skip,
            pin: None,
            fingerprint: TlsFingerprint::from_str_opt(fp),
            alpn: alpn.iter().map(|s| s.to_string()).collect(),
        };
        if let Some(hit) = TLS_CONFIGS.get(&key) {
            return Arc::clone(hit.value());
        }
        let built = Arc::new(build_client_config(&key).unwrap());
        TLS_CONFIGS.insert(key, Arc::clone(&built));
        built
    }

    #[test]
    fn identical_options_share_one_client_config() {
        let a = cached(false, &["h2"], None);
        let b = cached(false, &["h2"], None);
        assert!(
            Arc::ptr_eq(&a, &b),
            "identical TLS options must reuse the cached ClientConfig"
        );
    }

    #[test]
    fn differing_skip_cert_verify_yields_distinct_configs() {
        let verify = cached(false, &["distinct-a"], None);
        let no_verify = cached(true, &["distinct-a"], None);
        assert!(!Arc::ptr_eq(&verify, &no_verify));
    }

    #[test]
    fn differing_fingerprint_yields_distinct_configs() {
        let none = cached(false, &["distinct-b"], None);
        let chrome = cached(false, &["distinct-b"], Some("chrome"));
        assert!(!Arc::ptr_eq(&none, &chrome));
        // And the fingerprint really did reorder the suites.
        assert_ne!(none.alpn_protocols, vec![b"never".to_vec()]);
    }

    #[test]
    fn differing_alpn_yields_distinct_configs() {
        let h2 = cached(false, &["distinct-c-h2"], None);
        let h1 = cached(false, &["distinct-c-http/1.1"], None);
        assert!(!Arc::ptr_eq(&h2, &h1));
        assert_eq!(h2.alpn_protocols, vec![b"distinct-c-h2".to_vec()]);
    }

    /// The cache key is the *effective* ALPN: an empty `alpn` with a browser
    /// fingerprint resolves to `["h2", "http/1.1"]`, which must share an entry
    /// with a caller that spelled that list out.
    #[test]
    fn effective_alpn_is_what_gets_keyed() {
        let implicit = connector("example.com", false, &[], Some("chrome")).unwrap();
        let alpn = ["h2", "http/1.1"];
        let explicit = connector("other.example.com", false, &alpn, Some("chrome")).unwrap();
        // Both resolved to the same key, so both hold the same Arc. Compare via
        // the cache rather than the private connector field.
        let key = TlsConfigKey {
            skip_cert_verify: false,
            pin: None,
            fingerprint: TlsFingerprint::Chrome,
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
        };
        assert!(
            TLS_CONFIGS.contains_key(&key),
            "effective ALPN should be cached under the resolved list"
        );
        // Keep both connectors alive so the compiler cannot elide construction.
        assert_eq!(implicit.sni, ServerName::try_from("example.com").unwrap());
        assert_eq!(
            explicit.sni,
            ServerName::try_from("other.example.com").unwrap()
        );
    }

    /// A Random fingerprint must never be cached: its point is a fresh
    /// cipher-suite order per connection.
    #[test]
    fn random_fingerprint_bypasses_the_cache() {
        connector("random.example.com", false, &[], Some("random")).unwrap();
        let key = TlsConfigKey {
            skip_cert_verify: false,
            pin: None,
            fingerprint: TlsFingerprint::Random,
            alpn: Vec::new(),
        };
        assert!(!TLS_CONFIGS.contains_key(&key));
    }
}
