//! The interface outbound sockets are bound to while a TUN runs with
//! `auto-detect-interface`.
//!
//! mihomo compat: listener/sing_tun/server.go `cDialerInterfaceFinder` and
//! sing-tun's `DefaultInterfaceMonitor`. A network this machine is part of is
//! reached through the interface it is on, everything else through that of the
//! default route, and nothing through the TUN itself.

use std::fs;
use std::io;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use ipnet::IpNet;
use nix::ifaddrs::getifaddrs;
use nix::net::if_::InterfaceFlags;
use nix::sys::socket::SockaddrStorage;
use tracing::{debug, error, warn};

/// How soon a change is noticed. mihomo waits as long after the kernel told it
/// of one.
const MAX_AGE: Duration = Duration::from_secs(1);

pub struct Finder {
    tun: String,
    read_at: Option<Instant>,
    routes: Routes,
}

impl Finder {
    pub fn new(tun: &str) -> Self {
        Self {
            tun: tun.to_string(),
            read_at: None,
            routes: Routes::default(),
        }
    }

    /// The interface that leads to `destination`.
    pub fn interface_to(&mut self, destination: IpAddr) -> io::Result<String> {
        let interface = self.routes().interface_to(destination.to_canonical());
        // mihomo compat: it names an interface that does not exist, "to avoid
        // lookback": the packets would end up in the TUN again.
        interface
            .map(str::to_string)
            .ok_or_else(|| io::Error::other("no interface to leave through"))
    }

    /// The interface of the default route.
    pub fn default_interface(&mut self) -> Option<String> {
        self.routes().default.clone()
    }

    fn routes(&mut self) -> &Routes {
        if self.read_at.is_none_or(|at| at.elapsed() >= MAX_AGE) {
            let is_first = self.read_at.is_none();
            self.read_at = Some(Instant::now());
            match Routes::read(&self.tun) {
                Ok(routes) => {
                    if is_first || routes.default != self.routes.default {
                        match &routes.default {
                            Some(name) => {
                                warn!("[TUN] default interface changed by monitor, => {name}");
                            }
                            None => error!("[TUN] default interface lost by monitor"),
                        }
                    }
                    self.routes = routes;
                }
                Err(e) => debug!("[TUN] update interface: {e}"),
            }
        }
        &self.routes
    }
}

#[derive(Default)]
struct Routes {
    /// The addresses of the interfaces, and the networks they are part of.
    networks: Vec<(IpNet, String)>,
    /// Where the default route goes.
    default: Option<String>,
}

impl Routes {
    /// What the kernel knows, without `tun`.
    fn read(tun: &str) -> io::Result<Self> {
        let ip = |address: Option<SockaddrStorage>| {
            let address = address?;
            let ipv4 = address.as_sockaddr_in().map(|v4| v4.ip().into());
            ipv4.or_else(|| Some(address.as_sockaddr_in6()?.ip().into()))
        };
        let networks = getifaddrs()?
            .filter(|i| i.flags.contains(InterfaceFlags::IFF_UP) && i.interface_name != tun)
            .filter_map(|i| {
                let network = IpNet::with_netmask(ip(i.address)?, ip(i.netmask)?);
                Some((network.ok()?, i.interface_name))
            })
            .collect();

        // mihomo compat: the first one, and those of IPv4 come first. A system
        // without IPv6 has no table for it.
        let ipv4 = fs::read_to_string("/proc/net/route")?;
        let default = default_ipv4_route(&ipv4, tun).map(str::to_string);
        let default = default.or_else(|| {
            let ipv6 = fs::read_to_string("/proc/net/ipv6_route").ok()?;
            default_ipv6_route(&ipv6, tun).map(str::to_string)
        });
        Ok(Self { networks, default })
    }

    fn interface_to(&self, destination: IpAddr) -> Option<&str> {
        // mihomo compat: component/iface/iface.go ResolveInterfaceByAddr — two
        // interfaces may be on the same network with an address each.
        let network = self
            .networks
            .iter()
            .filter(|(network, _)| network.contains(&destination))
            .max_by_key(|(network, _)| (network.addr() == destination, network.prefix_len()));
        network
            .map(|(_, name)| name)
            .or(self.default.as_ref())
            .map(String::as_str)
    }
}

const RTF_UP: u32 = 0x1;
const RTF_REJECT: u32 = 0x200;

fn is_usable(flags: &str) -> bool {
    u32::from_str_radix(flags, 16).is_ok_and(|flags| flags & (RTF_UP | RTF_REJECT) == RTF_UP)
}

/// `table` is the main one, and has the route that is preferred first.
fn default_ipv4_route<'a>(table: &'a str, tun: &str) -> Option<&'a str> {
    table.lines().find_map(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        let [name, "00000000", _, flags, _, _, _, "00000000", ..] = fields[..] else {
            return None;
        };
        (name != tun && is_usable(flags)).then_some(name)
    })
}

/// `table` is all of them in one.
fn default_ipv6_route<'a>(table: &'a str, tun: &str) -> Option<&'a str> {
    table.lines().find_map(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        let [target, "00", _, _, _, _, _, _, flags, name] = fields[..] else {
            return None;
        };
        let is_default = target.bytes().all(|b| b == b'0');
        (is_default && name != tun && is_usable(flags)).then_some(name)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: whatever the destination was, sockets were bound to the
    /// interface of the default route, so that no server on the LAN could be
    /// reached.
    #[test]
    fn neighbours_are_reached_through_their_own_interface() {
        let network = |net: &str, name: &str| (net.parse().unwrap(), name.to_string());
        let mut routes = Routes {
            networks: vec![
                network("192.168.1.1/24", "br-lan"),
                network("192.168.1.2/24", "wlan0"),
                network("10.0.0.1/8", "wg0"),
                network("10.16.53.95/32", "pppoe-wan"),
                network("fd00::1/64", "br-lan"),
            ],
            default: Some("pppoe-wan".to_string()),
        };
        for (destination, name) in [
            ("192.168.1.1", "br-lan"),
            ("192.168.1.2", "wlan0"),
            ("10.16.53.95", "pppoe-wan"),
            ("10.16.53.96", "wg0"),
            ("fd00::5", "br-lan"),
            ("223.5.5.5", "pppoe-wan"),
            ("2400:3200::1", "pppoe-wan"),
        ] {
            let destination = destination.parse().unwrap();
            assert_eq!(routes.interface_to(destination), Some(name));
        }
        routes.default = None;
        assert_eq!(routes.interface_to("223.5.5.5".parse().unwrap()), None);
    }

    #[test]
    fn the_default_route_is_the_first_that_is_not_the_tun() {
        let ipv4 = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth2\t00000000\t00000000\t0201\t0\t0\t0\t00000000\t0\t0\t0
utun\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0
pppoe-wan\t00000000\t0100100A\t0003\t0\t0\t10\t00000000\t0\t0\t0
eth1\t00000000\t0101A8C0\t0003\t0\t0\t20\t00000000\t0\t0\t0
br-lan\t000D0A0A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";
        assert_eq!(default_ipv4_route(ipv4, "utun"), Some("pppoe-wan"));
        let without = ipv4.lines().filter(|l| !l.contains("0003\t"));
        let without: String = without.map(|l| format!("{l}\n")).collect();
        assert_eq!(default_ipv4_route(&without, "utun"), None);

        let zero = "0".repeat(32);
        let line = |target: &str, flags: &str, name: &str| {
            format!("{target} 00 {zero} 00 {zero} 00000400 00000001 00000000 {flags} {name:>8}\n")
        };
        let ipv6 = [
            line(&zero, "00000001", "utun"),
            line(&zero, "00200200", "lo"),
            line(&zero, "00450003", "eth0"),
        ];
        assert_eq!(default_ipv6_route(&ipv6.concat(), "utun"), Some("eth0"));
        assert_eq!(default_ipv6_route(&ipv6[..2].concat(), "utun"), None);
    }

    /// The kernel's tables are what they are taken for.
    #[test]
    fn the_routes_of_this_machine_can_be_read() {
        let mut finder = Finder::new("no-such-tun");
        let loopback = finder.interface_to("127.0.0.1".parse().unwrap());
        assert_eq!(loopback.unwrap(), "lo");
    }
}
