//! What is known about IP addresses: the country each is in, and the
//! autonomous system it belongs to.

use std::collections::BTreeSet;
use std::net::IpAddr;

use anyhow::{bail, Result};
use bytes::Bytes;
use ipnet::IpNet;
use maxminddb::Reader;
use serde::Deserialize;

use super::dat::{Field, Fields, Lists};
use crate::common::cidr::IpCidrSet;

/// The countries, and whatever else a database lists like one.
pub enum Countries {
    Mmdb(Reader<Bytes>),
    /// The countries of a GeoIP.dat that something refers to.
    Dat(Lists<Country>),
}

/// The networks of a country, and how many there are in the file.
pub struct Country(IpCidrSet, usize);

impl Countries {
    pub fn from_mmdb(content: Bytes, _wanted: &BTreeSet<String>) -> Result<Self> {
        Ok(Self::Mmdb(Reader::from_source(content)?))
    }

    pub fn from_dat(content: Bytes, wanted: &BTreeSet<String>) -> Result<Self> {
        Lists::parse(&content, wanted, |list, _| Country::parse(list)).map(Self::Dat)
    }

    /// Whether `ip` is in what `country`, in lower case, stands for.
    pub fn matches(&self, ip: IpAddr, country: &str) -> bool {
        let mmdb = match self {
            Self::Mmdb(mmdb) => mmdb,
            Self::Dat(lists) => return lists.matches(country, |list| list.0.contains(ip)),
        };
        let is_it = |code: &str| code.eq_ignore_ascii_case(country);
        lookup(mmdb, ip).is_some_and(|record| match record {
            Record::Code(code) => is_it(code),
            Record::Codes(codes) => codes.into_iter().any(is_it),
            Record::GeoLite2 { country } => is_it(country.iso_code),
        })
    }

    /// The number of networks in a country. An MMDB does not tell.
    ///
    /// mihomo compat: rules/common/geoip.go GetRecodeSize.
    pub fn count(&self, country: &str) -> usize {
        match self {
            Self::Mmdb(_) => 0,
            Self::Dat(lists) => lists.get(country).map_or(0, |list| list.1),
        }
    }
}

impl Country {
    /// Read the message `GeoIP`.
    ///
    /// mihomo compat: component/geodata/router/condition.go NewGeoIPMatcher,
    /// which takes no notice of `reverse_match`.
    fn parse(message: &[u8]) -> Result<Self> {
        let mut networks = Vec::new();
        for field in Fields(message) {
            if let (2, Field::Bytes(network)) = field? {
                let network = parse_network(network)?;
                networks.push((network.network(), network.broadcast()));
            }
        }
        let count = networks.len();
        Ok(Self(networks.into_iter().collect(), count))
    }
}

/// Read the message `CIDR`.
fn parse_network(message: &[u8]) -> Result<IpNet> {
    let mut address = &[][..];
    let mut prefix_len = 0;
    for field in Fields(message) {
        match field? {
            (1, Field::Bytes(bytes)) => address = bytes,
            (2, Field::Number(len)) => prefix_len = len,
            _ => {}
        }
    }
    let ip: IpAddr = match address.len() {
        4 => <[u8; 4]>::try_from(address)?.into(),
        16 => <[u8; 16]>::try_from(address)?.into(),
        len => bail!("an address of {len} bytes"),
    };
    Ok(IpNet::new(ip, prefix_len.try_into()?)?)
}

/// What the MMDBs have about an address.
///
/// mihomo compat: component/mmdb/reader.go LookupCode. It goes by the type of
/// the database, which comes to the same.
#[derive(Deserialize)]
#[serde(untagged)]
enum Record<'a> {
    /// `sing-geoip`, and `Meta-geoip0` for most addresses.
    Code(&'a str),
    /// `Meta-geoip0`.
    #[serde(borrow)]
    Codes(Vec<&'a str>),
    GeoLite2 {
        country: IsoCountry<'a>,
    },
}

#[derive(Deserialize)]
struct IsoCountry<'a> {
    iso_code: &'a str,
}

/// What an MMDB has about an address, nothing if it is damaged.
fn lookup<'a, T: Deserialize<'a>>(mmdb: &'a Reader<Bytes>, ip: IpAddr) -> Option<T> {
    mmdb.lookup(ip).ok()?.decode().ok()?
}

/// The autonomous systems.
pub struct Asns(Reader<Bytes>);

impl Asns {
    pub fn parse(content: Bytes, _wanted: &BTreeSet<String>) -> Result<Self> {
        Ok(Self(Reader::from_source(content)?))
    }

    /// The number of the system `ip` belongs to, 0 if that is not known.
    ///
    /// mihomo compat: component/mmdb/reader.go LookupASN, for the databases of
    /// MaxMind and DB-IP, and for the one of ipinfo.io.
    pub fn number(&self, ip: IpAddr) -> u32 {
        #[derive(Deserialize)]
        struct Record<'a> {
            autonomous_system_number: Option<u32>,
            asn: Option<&'a str>,
        }
        let number = lookup(&self.0, ip).and_then(|record: Record| {
            let of_ipinfo = || record.asn?.strip_prefix("AS")?.parse().ok();
            record.autonomous_system_number.or_else(of_ipinfo)
        });
        number.unwrap_or_default()
    }
}

#[cfg(test)]
pub(super) mod test_support {
    use std::net::IpAddr;

    use ipnet::IpNet;
    use serde_json::{json, Value};

    use super::super::dat::test_support::{bytes, number};

    /// An MMDB with a record for each of these networks.
    pub fn mmdb(kind: &str, networks: &[(&str, Value)]) -> Vec<u8> {
        mmdb_of_version(6, kind, networks)
    }

    /// The same for the addresses of IPv6, IPv4 included, or for IPv4 only.
    pub fn mmdb_of_version(version: u16, kind: &str, networks: &[(&str, Value)]) -> Vec<u8> {
        /// Where a branch of the search tree leads.
        #[derive(Clone, Copy)]
        enum Branch {
            Nowhere,
            Node(usize),
            Record(usize),
        }
        let mut nodes = vec![[Branch::Nowhere; 2]];
        let mut records = Vec::new();
        for (network, record) in networks {
            // IPv4 addresses are the first of IPv6.
            let (address, len) = match network.parse().unwrap() {
                IpNet::V4(net) if version == 4 => {
                    let address = u128::from(u32::from(net.network()));
                    (address << 96, net.prefix_len())
                }
                IpNet::V4(net) => (u32::from(net.network()).into(), net.prefix_len() + 96),
                IpNet::V6(net) => (u128::from(net.network()), net.prefix_len()),
            };
            let side = |depth| (address >> (127 - depth) & 1) as usize;
            let mut node = 0;
            for depth in 0..len - 1 {
                let next = nodes.len();
                let branch = &mut nodes[node][side(depth)];
                node = match *branch {
                    Branch::Node(node) => node,
                    _ => {
                        *branch = Branch::Node(next);
                        nodes.push([Branch::Nowhere; 2]);
                        next
                    }
                };
            }
            nodes[node][side(len - 1)] = Branch::Record(records.len());
            records.extend(encode(record));
        }
        let number = |branch: &Branch| match *branch {
            Branch::Nowhere => nodes.len(),
            Branch::Node(node) => node,
            Branch::Record(at) => nodes.len() + 16 + at,
        };
        let tree = nodes.iter().flatten().flat_map(|branch| {
            let number = number(branch) as u32;
            number.to_be_bytes().into_iter().skip(1)
        });
        let u16 = |number: u16| [&[5 << 5 | 2][..], &number.to_be_bytes()].concat();
        let metadata = [
            ("binary_format_major_version", u16(2)),
            ("binary_format_minor_version", u16(0)),
            ("build_epoch", vec![1, 9 - 7, 1]),
            ("database_type", encode(&json!(kind))),
            ("description", map(&[])),
            ("ip_version", u16(version)),
            ("languages", encode(&json!([]))),
            ("node_count", encode(&json!(nodes.len()))),
            ("record_size", u16(24)),
        ];
        [
            tree.collect(),
            vec![0; 16],
            records,
            b"\xab\xcd\xefMaxMind.com".to_vec(),
            map(&metadata),
        ]
        .concat()
    }

    /// The data format of the MMDB for short values.
    fn encode(value: &Value) -> Vec<u8> {
        match value {
            Value::String(text) => {
                let head = match text.len() as u8 {
                    len @ ..=28 => vec![2 << 5 | len],
                    len => vec![2 << 5 | 29, len - 29],
                };
                [&head, text.as_bytes()].concat()
            }
            Value::Number(number) => {
                let number = number.as_u64().unwrap() as u32;
                [&[6 << 5 | 4][..], &number.to_be_bytes()].concat()
            }
            Value::Array(items) => {
                let head = vec![items.len() as u8, 11 - 7];
                items
                    .iter()
                    .fold(head, |all, item| [all, encode(item)].concat())
            }
            Value::Object(fields) => {
                let fields = fields
                    .iter()
                    .map(|(name, value)| (&name[..], encode(value)));
                map(&fields.collect::<Vec<_>>())
            }
            _ => unreachable!(),
        }
    }

    fn map(fields: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let head = vec![7 << 5 | fields.len() as u8];
        fields.iter().fold(head, |all, (name, value)| {
            [all, encode(&json!(name)), value.clone()].concat()
        })
    }

    /// A network in a list of a GeoIP.dat.
    pub fn network(network: &str) -> Vec<u8> {
        let network: IpNet = network.parse().unwrap();
        let address = match network.addr() {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        [bytes(1, &address), number(2, network.prefix_len())].concat()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::dat::test_support::{bytes, file, number};
    use super::test_support::{mmdb, mmdb_of_version, network};
    use super::*;

    /// Which of `countries` an address is in.
    fn found<'a>(database: &Countries, ip: &str, countries: &[&'a str]) -> Vec<&'a str> {
        let ip = ip.parse().unwrap();
        let matches = |country: &&&str| database.matches(ip, country);
        countries.iter().filter(matches).copied().collect()
    }

    /// mihomo compat: component/mmdb/reader.go LookupCode.
    #[test]
    fn every_kind_of_mmdb_tells_the_country() {
        let iso = |code: &str| {
            let names = json!({"de": "Land", "en": "Country"});
            json!({
                "continent": {"code": "AS", "names": names.clone()},
                "country": {"geoname_id": 1, "iso_code": code, "names": names},
            })
        };
        for (kind, cn, us) in [
            ("GeoIP2-Country", iso("CN"), iso("US")),
            ("sing-geoip", json!("cn"), json!("us")),
            ("Meta-geoip0", json!("cn"), json!(["us", "cloudflare"])),
        ] {
            let networks = [
                ("1.0.1.0/24", cn.clone()),
                ("240e::/20", cn),
                ("1.1.1.0/24", us),
                // Known, but in no country.
                ("9.0.0.0/8", json!({"continent": {"code": "AS"}})),
            ];
            let content = mmdb(kind, &networks);
            let database = Countries::from_mmdb(content.into(), &BTreeSet::new()).unwrap();
            for (ip, countries) in [
                ("1.0.1.255", &["cn"][..]),
                ("240e:f:1::1", &["cn"]),
                ("1.1.1.1", &["us"]),
                ("1.0.2.0", &[]),
                ("9.9.9.9", &[]),
                ("2001:db8::1", &[]),
            ] {
                let found = found(&database, ip, &["cn", "us", "!cn"]);
                assert_eq!(found, countries, "{kind} {ip}");
            }
            let others = found(&database, "1.1.1.1", &["cloudflare"]);
            assert_eq!(others.len(), usize::from(kind == "Meta-geoip0"));
            assert_eq!(database.count("cn"), 0);
        }
    }

    /// Regression: `geodata-mode: true` was ignored.
    ///
    /// mihomo compat: component/geodata/utils.go LoadGeoIPMatcher.
    #[test]
    fn a_dat_file_lists_the_networks_of_each_country() {
        let cn = ["1.0.1.0/24", "1.0.2.0/23", "240e::/20"].map(network);
        // With `reverse_match` set.
        let us = [
            bytes(1, b"US"),
            bytes(2, &network("8.8.8.0/24")),
            number(3, 1),
        ]
        .concat();
        let content = [file(&[("CN", &cn)]), bytes(1, &us)].concat();
        let wanted = ["cn", "!cn", "us", "gone"].map(str::to_string).into();
        let database = Countries::from_dat(content.into(), &wanted).unwrap();
        for (ip, countries) in [
            ("1.0.1.1", &["cn"][..]),
            ("1.0.3.255", &["cn"]),
            ("1.0.4.0", &["!cn"]),
            ("240e:f::1", &["cn"]),
            ("240f::1", &["!cn"]),
            ("8.8.8.8", &["!cn", "us"]),
        ] {
            let found = found(&database, ip, &["cn", "!cn", "us", "gone"]);
            assert_eq!(found, countries, "{ip}");
        }
        let counts = ["cn", "!cn", "us", "gone"].map(|country| database.count(country));
        assert_eq!(counts, [3, 3, 1, 0]);

        for broken in [
            bytes(1, &[1, 2, 3]),
            [bytes(1, &[1, 2, 3, 4]), number(2, 33)].concat(),
        ] {
            let content = file(&[("cn", &[broken])]);
            assert!(Countries::from_dat(content.into(), &wanted).is_err());
        }
    }

    /// mihomo compat: component/mmdb/reader.go LookupASN.
    #[test]
    fn databases_tell_the_autonomous_system() {
        let maxmind = |number: u32| json!({"autonomous_system_number": number, "autonomous_system_organization": "x"});
        for (kind, record) in [
            ("GeoLite2-ASN", maxmind(13335)),
            (
                "ipinfo generic_asn_free.mmdb",
                json!({"asn": "AS13335", "domain": "x", "name": "y"}),
            ),
        ] {
            let content = mmdb(kind, &[("1.1.1.0/24", record)]);
            let database = Asns::parse(content.into(), &BTreeSet::new()).unwrap();
            let numbers =
                ["1.1.1.1", "1.1.2.1", "::1"].map(|ip| database.number(ip.parse().unwrap()));
            assert_eq!(numbers, [13335, 0, 0], "{kind}");
        }
    }

    /// Regression: an IPv6 address was looked up in a database of IPv4 ones
    /// by its first four bytes.
    #[test]
    fn a_database_of_ipv4_addresses_knows_no_others() {
        let content = mmdb_of_version(4, "sing-geoip", &[("36.0.0.0/8", json!("cn"))]);
        let database = Countries::from_mmdb(content.into(), &BTreeSet::new()).unwrap();
        assert!(database.matches("36.1.2.3".parse().unwrap(), "cn"));
        assert!(!database.matches("2401:203::1".parse().unwrap(), "cn"));
    }

    /// Regression: a lookup in a damaged file, as a router may have after it
    /// lost power, ended the core.
    #[test]
    fn a_damaged_database_does_no_harm() {
        use rand::{rngs::StdRng, Rng, SeedableRng};

        let networks = [
            ("1.0.1.0/24", json!({"country": {"iso_code": "CN"}})),
            ("1.1.1.0/24", json!(["cn", "us"])),
            ("240e::/20", json!("cn")),
            ("9.0.0.0/8", json!({"autonomous_system_number": 9})),
        ];
        let intact = mmdb("GeoIP2-Country", &networks);
        let mut rng = StdRng::seed_from_u64(1);
        let mut opened = 0;
        for _ in 0..20_000 {
            let mut content = intact.clone();
            for _ in 0..rng.gen_range(1..4) {
                let at = rng.gen_range(0..content.len());
                match rng.gen_range(0..4) {
                    0 => content.truncate(at + 1),
                    1 => content[at..].iter_mut().take(64).for_each(|byte| *byte = 0),
                    _ => content[at] = rng.gen(),
                }
            }
            let content = Bytes::from(content);
            let countries = Countries::from_mmdb(content.clone(), &BTreeSet::new());
            let (Ok(countries), Ok(asns)) = (countries, Asns::parse(content, &BTreeSet::new()))
            else {
                continue;
            };
            opened += 1;
            for ip in ["1.0.1.1", "1.1.1.1", "9.9.9.9", "240e::1", "::1"] {
                let ip = ip.parse().unwrap();
                countries.matches(ip, "cn");
                asns.number(ip);
            }
        }
        assert!(opened > 5_000, "{opened}");
    }

    #[test]
    fn anything_else_is_no_database() {
        let content = Bytes::from("<html>404 Not Found</html>");
        assert!(Countries::from_mmdb(content.clone(), &BTreeSet::new()).is_err());
        assert!(Asns::parse(content, &BTreeSet::new()).is_err());
    }
}
