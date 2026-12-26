//! Reader for MRS rule-set files, mihomo's compiled form of a rule provider.
//!
//! mihomo compat: rules/provider/mrs_reader.go — a zstd stream of the magic
//! `MRS\x01`, one byte for the behavior, an int64 rule count, an int64 length
//! of an extra section kept for later, and the body: component/trie
//! domain_set_bin.go for `domain`, component/cidr ipcidr_set_bin.go for
//! `ipcidr`. All integers are big-endian. `classical` has no MRS form.

use std::io::Read;
use std::net::{IpAddr, Ipv6Addr};

use anyhow::{anyhow, bail, ensure, Result};

use super::provider::{Behavior, RuleSet};
use crate::common::cidr::IpCidrSet;
use crate::common::domain_set::DomainSet;

const MAGIC: &[u8] = b"MRS\x01";

/// Far more than any list in use unpacks to. A broken or hostile file could
/// otherwise unpack to more than there is memory.
const MAX_SIZE: u64 = 256 << 20;

/// The rules in an MRS file for a provider of this behavior, and their number.
pub(super) fn parse(file: &[u8], behavior: Behavior) -> Result<(RuleSet, usize)> {
    let unpacked = unpack(file, MAX_SIZE)?;
    let mut reader = Reader(&unpacked);
    ensure!(reader.take(MAGIC.len())? == MAGIC, "invalid MrsMagic bytes");
    let expected = match behavior {
        Behavior::Domain => 0,
        Behavior::IpCidr => 1,
        Behavior::Classical => bail!("invalid format"),
    };
    ensure!(reader.take(1)? == [expected], "invalid behavior");
    let count = u64::from_be_bytes(reader.array()?) as usize;
    let extra = reader.length()?;
    reader.take(extra)?;

    ensure!(reader.take(1)? == [1], "version is invalid");
    let rules = match behavior {
        Behavior::IpCidr => RuleSet::IpCidr(read_ranges(&mut reader)?),
        _ => {
            let leaves = reader.words()?;
            let label_bitmap = reader.words()?;
            let labels = reader.length()?;
            let labels = reader.take(labels)?.to_vec();
            RuleSet::Domain(DomainSet::new(leaves, label_bitmap, labels)?)
        }
    };
    Ok((rules, count))
}

fn unpack(file: &[u8], limit: u64) -> Result<Vec<u8>> {
    let mut unpacked = Vec::new();
    ruzstd::decoding::StreamingDecoder::new(file)
        .map_err(|e| anyhow!("MRS zstd decode error: {e}"))?
        .take(limit + 1)
        .read_to_end(&mut unpacked)
        .map_err(|e| anyhow!("MRS zstd decode error: {e}"))?;
    ensure!(unpacked.len() as u64 <= limit, "MRS file is too large");
    Ok(unpacked)
}

/// Ranges as pairs of 16-byte addresses, IPv4 ones mapped into IPv6.
fn read_ranges(reader: &mut Reader) -> Result<IpCidrSet> {
    let length = reader.length()?;
    (0..length)
        .map(|_| Ok((reader.address()?, reader.address()?)))
        .collect()
}

/// What is left of the unpacked file.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        ensure!(len <= self.0.len(), "unexpected EOF");
        let (taken, rest) = self.0.split_at(len);
        self.0 = rest;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into()?)
    }

    /// The length of what follows, which must not be more than there is.
    fn length(&mut self) -> Result<usize> {
        let length = u64::from_be_bytes(self.array()?);
        ensure!(length <= self.0.len() as u64, "length is invalid");
        Ok(length as usize)
    }

    fn words(&mut self) -> Result<Vec<u64>> {
        let length = self.length()?;
        (0..length)
            .map(|_| Ok(u64::from_be_bytes(self.array()?)))
            .collect()
    }

    fn address(&mut self) -> Result<IpAddr> {
        Ok(Ipv6Addr::from(self.array::<16>()?).to_canonical())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    /// What mihomo v1.19.34 `convert-ruleset domain text` makes of baidu.com,
    /// +.qq.com, .weixin.example, *.star.example, time.*.com, cn and +.cn.
    const DOMAINS: &str = "KLUv/QQA/QIA1ARNUlMBAAcBAAAoCQgIEEAAAlaVVVVYqqqoBtVVrQAALWVtbmxvY3BjLm0uK2EqcXV4LnFkZWUuaS5tK2FucmliaWF0eHRpc2UudyouKwYAOYWAgGSOq0mAhVwypwW92U7X";
    /// And `convert-ruleset ipcidr text` of 10.0.0.0/8, 192.168.1.0/24,
    /// 1.1.1.1/32, 2001:db8::/32 and fc00::/7.
    const RANGES: &str = "KLUv/QQALQIA9AFNUlMBAQAFAAAAAP//AQEK////wKj/IAENuP/8AP3/EABAxkAiLhgw64kDGAojCMHAgA8QCAJxM39gqig0J6pgxuDg99Y1Qw==";

    fn decode(file: &str) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode(file)
            .unwrap()
    }

    fn pack(unpacked: &[u8]) -> Vec<u8> {
        let level = ruzstd::encoding::CompressionLevel::Uncompressed;
        ruzstd::encoding::compress_to_vec(unpacked, level)
    }

    #[test]
    fn domains_of_a_file_made_by_mihomo() {
        let (rules, count) = parse(&decode(DOMAINS), Behavior::Domain).unwrap();
        let RuleSet::Domain(domains) = rules else {
            panic!("{rules:?}");
        };
        assert_eq!(count, 7);
        for (name, held) in [
            ("baidu.com", true),
            ("www.baidu.com", false),
            ("qq.com", true),
            ("a.b.qq.com", true),
            ("aqq.com", false),
            ("weixin.example", false),
            ("a.b.weixin.example", true),
            ("star.example", false),
            ("a.star.example", true),
            ("a.b.star.example", false),
            ("time.apple.com", true),
            ("time.a.b.com", false),
            ("cn", true),
            ("a.cn", true),
        ] {
            assert_eq!(domains.has(name), held, "{name}");
        }
    }

    /// Regression: `ipcidr` files were refused, and the rules naming such a
    /// provider dropped with them.
    #[test]
    fn ranges_of_a_file_made_by_mihomo() {
        let (rules, count) = parse(&decode(RANGES), Behavior::IpCidr).unwrap();
        let RuleSet::IpCidr(ranges) = rules else {
            panic!("{rules:?}");
        };
        assert_eq!(count, 5);
        for (ip, held) in [
            ("10.0.0.0", true),
            ("10.255.255.255", true),
            ("11.0.0.0", false),
            ("192.168.1.77", true),
            ("192.168.2.1", false),
            ("1.1.1.1", true),
            ("1.1.1.2", false),
            ("2001:db8::1", true),
            ("2001:db9::1", false),
            ("fd12::1", true),
            ("fe80::1", false),
        ] {
            assert_eq!(ranges.contains(ip.parse().unwrap()), held, "{ip}");
        }
    }

    #[test]
    fn a_file_for_another_behavior_is_refused() {
        for (file, behavior, error) in [
            (decode(DOMAINS), Behavior::IpCidr, "invalid behavior"),
            (decode(RANGES), Behavior::Domain, "invalid behavior"),
            (decode(DOMAINS), Behavior::Classical, "invalid format"),
            (pack(b"MRS\x02"), Behavior::Domain, "invalid MrsMagic bytes"),
            (
                b"not zstd".to_vec(),
                Behavior::Domain,
                "MRS zstd decode error",
            ),
        ] {
            let got = parse(&file, behavior).unwrap_err().to_string();
            assert!(got.starts_with(error), "{got}");
        }
    }

    /// Release builds abort on a panic, so a broken file must only be an
    /// error, wherever it breaks off and whatever its lengths claim.
    #[test]
    fn broken_files_are_errors() {
        for (file, behavior) in [(DOMAINS, Behavior::Domain), (RANGES, Behavior::IpCidr)] {
            let good = unpack(&decode(file), MAX_SIZE).unwrap();
            assert!(parse(&pack(&good), behavior).is_ok());
            for len in 0..good.len() {
                assert!(parse(&pack(&good[..len]), behavior).is_err(), "{len}");
            }
            for at in 0..good.len() {
                for value in [0, 0x7f, 0xff] {
                    let mut broken = good.clone();
                    broken[at] = value;
                    if let Ok((RuleSet::Domain(domains), _)) = parse(&pack(&broken), behavior) {
                        domains.has("a.b.weixin.example");
                    }
                }
            }
        }
    }

    /// mihomo compat: mrs_reader.go skips a section reserved for later.
    #[test]
    fn the_extra_section_is_skipped() {
        let mut file = unpack(&decode(RANGES), MAX_SIZE).unwrap();
        file[13..21].copy_from_slice(&3u64.to_be_bytes());
        file.splice(21..21, *b"xyz");
        let (_, count) = parse(&pack(&file), Behavior::IpCidr).unwrap();
        assert_eq!(count, 5);
    }

    #[test]
    fn what_unpacks_to_too_much_is_refused() {
        let packed = pack(&[0; 1001]);
        assert_eq!(unpack(&packed, 1001).unwrap().len(), 1001);
        let error = unpack(&packed, 1000).unwrap_err().to_string();
        assert_eq!(error, "MRS file is too large");
    }
}
