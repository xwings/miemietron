//! Networks, and sets of IP addresses given by them or by ranges.

use std::net::IpAddr;

use anyhow::{anyhow, Result};
use ipnet::IpNet;

/// Parse `ADDRESS/BITS`.
///
/// mihomo compat: Go's netip.ParsePrefix. The parsers of `IpNet` and `u8` let
/// numbers begin with zeros and a sign.
pub fn parse_prefix(text: &str) -> Result<IpNet> {
    let parse = || {
        let (address, bits) = text.split_once('/')?;
        if bits != "0" && bits.starts_with(['0', '+']) {
            return None;
        }
        IpNet::new(address.parse().ok()?, bits.parse().ok()?).ok()
    };
    parse().ok_or_else(|| anyhow!("invalid prefix: {text}"))
}

/// Address ranges, both ends included, sorted and without overlap.
///
/// mihomo compat: component/cidr/ipcidr_set.go `IpCidrSet`.
#[derive(Debug, Default)]
pub struct IpCidrSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpCidrSet {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => contains(&self.v4, ip.into()),
            IpAddr::V6(ip) => contains(&self.v6, ip.into()),
        }
    }
}

/// Collects (first, last) pairs. One that mixes address families or runs
/// backwards holds no address.
impl FromIterator<(IpAddr, IpAddr)> for IpCidrSet {
    fn from_iter<I: IntoIterator<Item = (IpAddr, IpAddr)>>(ranges: I) -> Self {
        let mut set = Self::default();
        for range in ranges {
            match range {
                (IpAddr::V4(first), IpAddr::V4(last)) => set.v4.push((first.into(), last.into())),
                (IpAddr::V6(first), IpAddr::V6(last)) => set.v6.push((first.into(), last.into())),
                _ => {}
            }
        }
        merge(&mut set.v4);
        merge(&mut set.v6);
        set
    }
}

/// Collects networks.
impl FromIterator<IpNet> for IpCidrSet {
    fn from_iter<I: IntoIterator<Item = IpNet>>(networks: I) -> Self {
        let ends = |network: IpNet| (network.network(), network.broadcast());
        networks.into_iter().map(ends).collect()
    }
}

fn merge<T: Ord + Copy>(ranges: &mut Vec<(T, T)>) {
    ranges.retain(|(first, last)| first <= last);
    ranges.sort_unstable();
    ranges.dedup_by(|next, kept| {
        let overlaps = next.0 <= kept.1;
        if overlaps {
            kept.1 = kept.1.max(next.1);
        }
        overlaps
    });
    ranges.shrink_to_fit();
}

fn contains<T: Ord>(ranges: &[(T, T)], address: T) -> bool {
    let after = ranges.partition_point(|(first, _)| *first <= address);
    after > 0 && address <= ranges[after - 1].1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_hold_their_ends_and_everything_between() {
        let range = |first: &str, last: &str| (first.parse().unwrap(), last.parse().unwrap());
        let set: IpCidrSet = [
            range("10.0.5.0", "10.0.9.255"),
            // Overlaps the one above, and holds the next.
            range("10.0.0.0", "10.0.6.255"),
            range("10.0.1.0", "10.0.1.7"),
            range("0.0.0.0", "0.0.0.0"),
            range("255.255.255.0", "255.255.255.255"),
            range("2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"),
            // Malformed, as a broken file might have them.
            range("20.0.0.9", "20.0.0.1"),
            range("30.0.0.0", "2001:db9::"),
        ]
        .into_iter()
        .collect();

        for (ip, held) in [
            ("0.0.0.0", true),
            ("0.0.0.1", false),
            ("9.255.255.255", false),
            ("10.0.0.0", true),
            ("10.0.3.1", true),
            ("10.0.9.255", true),
            ("10.0.10.0", false),
            ("20.0.0.1", false),
            ("20.0.0.5", false),
            ("20.0.0.9", false),
            ("30.0.0.0", false),
            ("255.255.254.255", false),
            ("255.255.255.255", true),
            ("::", false),
            ("2001:db8::1", true),
            ("2001:db9::", false),
            ("::ffff:10.0.3.1", false),
        ] {
            assert_eq!(set.contains(ip.parse().unwrap()), held, "{ip}");
        }
        assert!(!IpCidrSet::default().contains("0.0.0.0".parse().unwrap()));
    }

    #[test]
    fn a_prefix_is_an_address_and_a_number_of_bits() {
        for (text, parsed) in [
            ("10.1.2.3/8", Some("10.0.0.0/8")),
            ("0.0.0.0/0", Some("0.0.0.0/0")),
            ("1.1.1.1/32", Some("1.1.1.1/32")),
            ("2001:db8::1/32", Some("2001:db8::/32")),
            ("::ffff:1.2.3.4/120", Some("::ffff:1.2.3.0/120")),
            ("1.1.1.1", None),
            ("1.1.1.1/", None),
            ("1.1.1.1/33", None),
            ("1.1.1.1/08", None),
            ("1.1.1.1/00", None),
            ("1.1.1.1/+8", None),
            ("1.1.1.1/-8", None),
            ("1.1.1.01/8", None),
            ("1.1.1.1 /8", None),
            ("1.1.1.1/8/8", None),
            ("2001:db8::/129", None),
            ("fe80::1%eth0/64", None),
            ("/8", None),
        ] {
            let prefix = parse_prefix(text).ok();
            let parsed = parsed.map(|network| network.parse().unwrap());
            assert_eq!(prefix.map(|prefix| prefix.trunc()), parsed, "{text}");
        }
    }
}
