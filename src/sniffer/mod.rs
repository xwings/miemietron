// Protocol sniffers for HTTP, TLS, and QUIC.

mod http;
mod policy;
pub mod quic;

#[cfg(test)]
pub(crate) use policy::test_support;
pub use policy::{Policy, Protocol};

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

/// How long a destination is remembered after its latest failure.
const SNIFF_SKIP_TTL: Duration = Duration::from_secs(600);

/// Failures in a row that are tolerated before sniffing is skipped.
const SNIFF_SKIP_THRESHOLD: u8 = 5;

/// Destinations to remember.
const SNIFF_SKIP_SIZE: usize = 128;

/// The destinations that sniffing has repeatedly failed for. It is skipped
/// for them, because each attempt holds the connection up.
///
/// mihomo compat: `skipList` in component/sniffer/dispatcher.go, an
/// `lru.New(WithSize(128), WithAge(600))`.
#[derive(Default)]
pub struct SniffCache {
    skip_list: Mutex<HashMap<SocketAddr, Failures>>,
}

struct Failures {
    count: u8,
    latest: Instant,
    used: Instant,
}

impl SniffCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether not to sniff a connection to `dst`.
    pub fn should_skip(&self, dst: SocketAddr) -> bool {
        let mut skip_list = self.skip_list.lock();
        let Some(failures) = skip_list.get_mut(&dst) else {
            return false;
        };
        failures.used = Instant::now();
        failures.count > SNIFF_SKIP_THRESHOLD && failures.latest.elapsed() < SNIFF_SKIP_TTL
    }

    pub fn record_failure(&self, dst: SocketAddr) {
        let now = Instant::now();
        let mut skip_list = self.skip_list.lock();
        if skip_list.len() >= SNIFF_SKIP_SIZE && !skip_list.contains_key(&dst) {
            let oldest = skip_list.iter().min_by_key(|(_, failures)| failures.used);
            if let Some(oldest) = oldest.map(|(dst, _)| *dst) {
                skip_list.remove(&oldest);
            }
        }
        let failures = skip_list.entry(dst).or_insert(Failures {
            count: 0,
            latest: now,
            used: now,
        });
        if now - failures.latest >= SNIFF_SKIP_TTL {
            failures.count = 0;
        }
        failures.count = failures.count.saturating_add(1);
        (failures.latest, failures.used) = (now, now);
    }

    pub fn record_success(&self, dst: SocketAddr) {
        self.skip_list.lock().remove(&dst);
    }
}

/// Result of a TCP sniff attempt over buffered bytes.
/// mihomo compat: `errNeedAtLeastData` (tls_sniffer.go) tells the dispatcher
/// to peek again until the whole TLS record is buffered — modern browser
/// ClientHellos with post-quantum key shares exceed a single read.
pub enum SniffAttempt {
    Found(String),
    /// Need at least this many bytes buffered before deciding.
    NeedMore(usize),
    Fail,
}

/// Sniff the domain from the initial bytes of a TCP connection. QUIC has a
/// stateful sniffer of its own in `quic`.
pub fn sniff_domain_ex(data: &[u8]) -> SniffAttempt {
    if data.is_empty() {
        return SniffAttempt::NeedMore(1);
    }

    if data[0] == 0x16 {
        return sniff_tls(data);
    }

    http::sniff_http(data)
}

/// mihomo compat: metadata.IsDomainName (net/dnsmessage rules) — the sniffed
/// host must be a plausible DNS name; IP literals are rejected separately.
pub fn is_domain_name(host: &str) -> bool {
    if host.is_empty() || host.len() > 254 || host == "." {
        return false;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    !host.is_empty()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

pub(super) fn sniff_tls(data: &[u8]) -> SniffAttempt {
    let mut offset = 0;
    let mut hello = Vec::new();
    loop {
        if data.len() < offset + 5 {
            return SniffAttempt::NeedMore(offset + 5);
        }
        if data[offset] != 0x16 || data[offset + 1] != 3 {
            return SniffAttempt::Fail;
        }
        let length = u16::from_be_bytes([data[offset + 3], data[offset + 4]]) as usize;
        if length == 0 || length > 16384 || hello.len() + length > 64 * 1024 {
            return SniffAttempt::Fail;
        }
        let end = offset + 5 + length;
        let previous = hello.len();
        hello.extend_from_slice(&data[offset + 5..end.min(data.len())]);
        match read_client_hello(&hello) {
            SniffAttempt::NeedMore(want) if data.len() < end => {
                return SniffAttempt::NeedMore(offset + 5 + (want - previous).min(length));
            }
            SniffAttempt::NeedMore(_) => offset = end,
            result => return result,
        }
    }
}

/// Shared TLS/QUIC ClientHello parser. A complete server_name field is enough;
/// trailing padding need not arrive. All lengths remain inside the declared
/// handshake, extensions, and name-list boundaries.
fn read_client_hello(data: &[u8]) -> SniffAttempt {
    fn parse(data: &[u8]) -> Result<String, SniffAttempt> {
        if data.is_empty() {
            return Err(SniffAttempt::NeedMore(1));
        }
        if data[0] != 1 {
            return Err(SniffAttempt::Fail);
        }
        if data.len() < 4 {
            return Err(SniffAttempt::NeedMore(4));
        }
        let total =
            4 + ((usize::from(data[1]) << 16) | (usize::from(data[2]) << 8) | usize::from(data[3]));
        let need = |end| {
            if end > total {
                Err(SniffAttempt::Fail)
            } else if end > data.len() {
                Err(SniffAttempt::NeedMore(end))
            } else {
                Ok(())
            }
        };
        let u16_at = |pos| u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        let mut pos = 38; // handshake header, legacy_version, random
        need(pos + 1)?;
        let session = usize::from(data[pos]);
        if session > 32 {
            return Err(SniffAttempt::Fail);
        }
        pos += 1 + session;
        need(pos + 2)?;
        let ciphers = u16_at(pos);
        if ciphers % 2 != 0 {
            return Err(SniffAttempt::Fail);
        }
        pos += 2 + ciphers;
        need(pos + 1)?;
        let compression = usize::from(data[pos]);
        pos += 1 + compression;
        need(pos + 2)?;
        let extensions_end = pos + 2 + u16_at(pos);
        if extensions_end != total {
            return Err(SniffAttempt::Fail);
        }
        pos += 2;
        while pos < extensions_end {
            need(pos + 4)?;
            let kind = u16_at(pos);
            let extension_end = pos + 4 + u16_at(pos + 2);
            if extension_end > extensions_end {
                return Err(SniffAttempt::Fail);
            }
            pos += 4;
            if kind != 0 {
                if extension_end == extensions_end {
                    return Err(SniffAttempt::Fail);
                }
                need(extension_end)?;
                pos = extension_end;
                continue;
            }
            if pos + 2 > extension_end {
                return Err(SniffAttempt::Fail);
            }
            need(pos + 2)?;
            let names_end = pos + 2 + u16_at(pos);
            if names_end != extension_end {
                return Err(SniffAttempt::Fail);
            }
            pos += 2;
            while pos < names_end {
                if pos + 3 > names_end {
                    return Err(SniffAttempt::Fail);
                }
                need(pos + 3)?;
                let name_type = data[pos];
                let name_end = pos + 3 + u16_at(pos + 1);
                if name_end > names_end {
                    return Err(SniffAttempt::Fail);
                }
                pos += 3;
                need(name_end)?;
                if name_type == 0 {
                    let name = std::str::from_utf8(&data[pos..name_end])
                        .map_err(|_| SniffAttempt::Fail)?;
                    if name.ends_with('.') {
                        return Err(SniffAttempt::Fail);
                    }
                    return Ok(name.to_string());
                }
                pos = name_end;
            }
        }
        Err(SniffAttempt::Fail)
    }
    match parse(data) {
        Ok(host) => SniffAttempt::Found(host),
        Err(verdict) => verdict,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn addr1() -> SocketAddr {
        "1.2.3.4:443".parse().unwrap()
    }

    /// Build a minimal, RFC-conformant TLS 1.2 ClientHello with a single SNI
    /// extension: version(2) + random(32) + session_id_len(1) + session_id +
    /// cipher_suites + compression + extensions.
    pub(super) fn build_client_hello(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();

        // SNI extension data:
        //   sni_list_len (2) + name_type (1) + name_len (2) + name
        let sni_list_len = (1 + 2 + sni_bytes.len()) as u16;
        let sni_ext_data_len = 2 + sni_list_len;

        let mut sni_ext = Vec::new();
        // Extension type: SNI (0x0000)
        sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
        // Extension data length
        sni_ext.extend_from_slice(&sni_ext_data_len.to_be_bytes());
        // SNI list length
        sni_ext.extend_from_slice(&sni_list_len.to_be_bytes());
        // Name type: hostname (0)
        sni_ext.push(0x00);
        // Name length
        sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        // Name
        sni_ext.extend_from_slice(sni_bytes);

        let extensions_len = sni_ext.len() as u16;

        // ClientHello body (RFC 5246 §7.4.1.2):
        //   version(2) + random(32) + session_id_len(1) + session_id +
        //   cipher_suites_len(2) + cipher_suite(2) +
        //   comp_len(1) + comp(1) +
        //   extensions_len(2) + extensions
        let mut ch_body = Vec::new();
        // Version: TLS 1.2
        ch_body.extend_from_slice(&[0x03, 0x03]);
        // Random (32 bytes)
        ch_body.extend_from_slice(&[0xABu8; 32]);
        // Session ID: length 0 (no session id bytes)
        ch_body.push(0x00);
        // Cipher suites length: 2 (one cipher suite)
        ch_body.extend_from_slice(&[0x00, 0x02]);
        // One cipher suite
        ch_body.extend_from_slice(&[0x00, 0x9c]);
        // Compression methods length: 1
        ch_body.push(0x01);
        // Compression method: null
        ch_body.push(0x00);
        // Extensions length
        ch_body.extend_from_slice(&extensions_len.to_be_bytes());
        // Extensions
        ch_body.extend_from_slice(&sni_ext);

        // Handshake header:
        //   type(1) = ClientHello(0x01) + length(3)
        let ch_len = ch_body.len();
        let mut handshake = vec![
            0x01, // ClientHello
            ((ch_len >> 16) & 0xFF) as u8,
            ((ch_len >> 8) & 0xFF) as u8,
            (ch_len & 0xFF) as u8,
        ];
        handshake.extend_from_slice(&ch_body);

        // TLS record layer:
        //   type(1) = Handshake(0x16) + version(2) + length(2)
        let hs_len = handshake.len();
        let mut record = Vec::new();
        record.push(0x16); // Handshake
        record.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record version (common)
        record.extend_from_slice(&(hs_len as u16).to_be_bytes());
        record.extend_from_slice(&handshake);

        record
    }

    #[test]
    fn the_first_byte_tells_tls_from_http() {
        let tls = build_client_hello("tls.example.com");
        let http = b"GET / HTTP/1.1\r\nHost: http.example.com\r\n\r\n";
        for (data, expected) in [(&tls[..], "tls.example.com"), (http, "http.example.com")] {
            assert!(
                matches!(sniff_domain_ex(data), SniffAttempt::Found(host) if host == expected),
                "{expected}"
            );
        }
        assert!(matches!(sniff_domain_ex(&[]), SniffAttempt::NeedMore(1)));
    }

    #[test]
    fn tls_client_hello_across_records_and_partial_reads() {
        let original = build_client_hello("fragmented.example.com");
        let hello = &original[5..];
        let mut wire = Vec::new();
        for part in hello.chunks(17) {
            wire.extend_from_slice(&[0x16, 3, 3]);
            wire.extend_from_slice(&(part.len() as u16).to_be_bytes());
            wire.extend_from_slice(part);
        }
        for n in 0..wire.len() {
            assert!(matches!(sniff_tls(&wire[..n]), SniffAttempt::NeedMore(want) if want > n));
        }
        assert!(
            matches!(sniff_tls(&wire), SniffAttempt::Found(host) if host == "fragmented.example.com")
        );
    }

    /// The bytes of the whole name are there, but its list ends before.
    #[test]
    fn a_name_cannot_run_past_the_end_of_its_list() {
        let mut hello = build_client_hello("www.example.com")[5..].to_vec();
        // The low bytes of the lengths of the extension and the list in it.
        for at in [50, 52] {
            hello[at] -= 4;
        }
        assert!(matches!(read_client_hello(&hello), SniffAttempt::Fail));
    }

    /// mihomo compat: dispatcher.go skips when the count is above 5.
    #[test]
    fn sniff_cache_skips_a_destination_after_six_failures_in_a_row() {
        let cache = SniffCache::new();
        for failures in 1..=6 {
            cache.record_failure(addr1());
            assert_eq!(cache.should_skip(addr1()), failures == 6, "{failures}");
        }
        for other in ["5.6.7.8:443", "1.2.3.4:80"] {
            assert!(!cache.should_skip(other.parse().unwrap()), "{other}");
        }
        cache.record_success(addr1());
        assert!(!cache.should_skip(addr1()));
    }

    #[test]
    fn sniff_cache_ttl_expiry() {
        let cache = SniffCache::new();
        for _ in 0..6 {
            cache.record_failure(addr1());
        }
        let age_by = |time| {
            let mut skip_list = cache.skip_list.lock();
            skip_list.get_mut(&addr1()).unwrap().latest -= time;
        };
        age_by(SNIFF_SKIP_TTL / 2);
        assert!(cache.should_skip(addr1()));
        age_by(SNIFF_SKIP_TTL / 2);
        assert!(!cache.should_skip(addr1()));
        cache.record_failure(addr1());
        assert!(!cache.should_skip(addr1()), "it starts over");
    }

    /// Regression: every destination that failed once was kept for good.
    #[test]
    fn sniff_cache_remembers_only_the_destinations_in_use() {
        let cache = SniffCache::new();
        for _ in 0..6 {
            cache.record_failure(addr1());
        }
        for port in 1..=1000 {
            assert!(cache.should_skip(addr1()));
            cache.record_failure(SocketAddr::from(([9, 9, 9, 9], port)));
        }
        assert_eq!(cache.skip_list.lock().len(), SNIFF_SKIP_SIZE);
    }
}
