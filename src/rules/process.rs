#[cfg(unix)]
use std::net::IpAddr;
use std::net::SocketAddr;
use std::path::Path;

/// The process behind a connection; empty if it is not known.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize)]
pub struct Process {
    /// Who runs it.
    pub uid: u32,
    #[serde(rename = "process")]
    pub name: String,
    #[serde(rename = "processPath")]
    pub path: String,
}

/// Look up the process that owns the socket `src` of a `network`, "tcp" or
/// "udp".
pub fn lookup_process(network: &str, src: SocketAddr) -> Option<Process> {
    let (uid, path) = owner_of(network, src)?;
    let name = Path::new(&path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.clone());
    #[cfg(target_os = "android")]
    let name = package_of(uid).unwrap_or(name);

    Some(Process { uid, name, path })
}

/// The app that `uid` stands for, if it is but one.
///
/// mihomo compat: listener/sing_tun/server_android.go findPackageName — an app goes
/// by its package, whichever of its processes it is. Apps that share a user have a
/// name in common there, which is not in this file.
#[cfg(target_os = "android")]
fn package_of(uid: u32) -> Option<String> {
    let packages = std::fs::read_to_string("/data/system/packages.list").ok()?;
    // The same app has another number for each user of the phone.
    let app = (uid % 100_000).to_string();
    let mut names = packages.lines().filter_map(|line| {
        let mut fields = line.split(' ');
        let name = fields.next()?;
        (fields.next()? == app).then(|| name.to_string())
    });
    let name = names.next()?;
    names.next().is_none().then_some(name)
}

/// mihomo compat: component/process/process_windows.go — users have no numbers.
#[cfg(windows)]
fn owner_of(network: &str, src: SocketAddr) -> Option<(u32, String)> {
    Some((0, crate::common::windows::owner_of(network, src)?))
}

/// Strategy:
/// 1. Parse /proc/net/{tcp,udp} (or tcp6, udp6) to find the inode of the socket
///    and whose it is.
/// 2. Scan /proc/*/fd/ symlinks to find which PID owns that inode.
/// 3. Read /proc/{pid}/exe to get the process executable path.
#[cfg(unix)]
fn owner_of(network: &str, src: SocketAddr) -> Option<(u32, String)> {
    let socket = find_socket(network, src);
    // mihomo compat: component/process/process_linux.go — the apps of Android use
    // sockets of IPv6 for IPv4 as well.
    #[cfg(target_os = "android")]
    let socket = socket.or_else(|| match src.ip() {
        IpAddr::V4(ip) => find_socket(network, (ip.to_ipv6_mapped(), src.port()).into()),
        IpAddr::V6(_) => None,
    });
    let (uid, inode) = socket?;
    let pid = find_pid_by_inode(inode)?;
    Some((uid, read_process_exe(pid)?))
}

#[cfg(unix)]
fn find_socket(network: &str, src: SocketAddr) -> Option<(u32, u64)> {
    let family = if src.is_ipv4() { "" } else { "6" };
    let content = std::fs::read_to_string(format!("/proc/net/{network}{family}")).ok()?;
    let target_hex_port = format!("{:04X}", src.port());
    let target_hex_ip = ip_to_proc_hex(&src.ip());
    // A UDP socket usually sends from no address in particular.
    let is_any = |hex_ip: &str| network == "udp" && hex_ip.bytes().all(|digit| digit == b'0');

    for line in content.lines().skip(1) {
        // Each line: sl local_address rem_address st tx_queue:rx_queue ... uid timeout inode ...
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }

        let local_addr = fields[1]; // e.g. "0100007F:1F90"
        if let Some((hex_ip, hex_port)) = local_addr.split_once(':') {
            if hex_port == target_hex_port && (hex_ip == target_hex_ip || is_any(hex_ip)) {
                if let (Ok(uid), Ok(inode)) = (fields[7].parse(), fields[9].parse()) {
                    if inode != 0 {
                        return Some((uid, inode));
                    }
                }
            }
        }
    }

    None
}

#[cfg(unix)]
fn ip_to_proc_hex(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            // /proc/net/tcp stores IPv4 in little-endian hex
            let octets = v4.octets();
            format!(
                "{:02X}{:02X}{:02X}{:02X}",
                octets[3], octets[2], octets[1], octets[0]
            )
        }
        IpAddr::V6(v6) => {
            // /proc/net/tcp6 stores IPv6 as 4 groups of 32-bit little-endian hex
            let octets = v6.octets();
            let mut hex = String::with_capacity(32);
            // Process in groups of 4 bytes, each group in little-endian order
            for chunk in octets.chunks(4) {
                hex.push_str(&format!(
                    "{:02X}{:02X}{:02X}{:02X}",
                    chunk[3], chunk[2], chunk[1], chunk[0]
                ));
            }
            hex
        }
    }
}

#[cfg(unix)]
fn find_pid_by_inode(target_inode: u64) -> Option<u32> {
    let target_link = format!("socket:[{target_inode}]");

    let proc_dir = match std::fs::read_dir("/proc") {
        Ok(d) => d,
        Err(_) => return None,
    };

    for entry in proc_dir.flatten() {
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();

        // Only look at numeric directories (PIDs)
        let pid: u32 = match name.parse() {
            Ok(p) => p,
            Err(_) => continue,
        };

        let fd_dir = format!("/proc/{pid}/fd");
        let fd_entries = match std::fs::read_dir(&fd_dir) {
            Ok(d) => d,
            Err(_) => continue, // Permission denied or process exited
        };

        for fd_entry in fd_entries.flatten() {
            if let Ok(link) = std::fs::read_link(fd_entry.path()) {
                if link.to_string_lossy() == target_link {
                    return Some(pid);
                }
            }
        }
    }

    None
}

/// mihomo compat: component/process/process_linux.go — all apps of Android run
/// the same program, so a process goes by the name it is started with.
#[cfg(target_os = "android")]
fn read_process_exe(pid: u32) -> Option<String> {
    let command = std::fs::read_to_string(format!("/proc/{pid}/cmdline")).ok()?;
    let name = command.split(|c: char| c.is_control() || c.is_whitespace());
    let name = Path::new(name.into_iter().next()?).file_name()?;
    Some(name.to_string_lossy().into_owned())
}

#[cfg(target_os = "linux")]
fn read_process_exe(pid: u32) -> Option<String> {
    let exe_path = format!("/proc/{pid}/exe");
    match std::fs::read_link(&exe_path) {
        Ok(path) => {
            let path_str = path.to_string_lossy().to_string();
            // Kernel may append " (deleted)" to deleted executables
            let path_str = path_str.trim_end_matches(" (deleted)").to_string();
            Some(path_str)
        }
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};

    #[test]
    fn finds_the_owner_of_a_socket() {
        let path = std::env::current_exe().unwrap();
        // There it goes by its name alone.
        #[cfg(target_os = "android")]
        let path = Path::new(path.file_name().unwrap());
        #[cfg(unix)]
        let uid = unsafe { libc::getuid() };
        #[cfg(windows)]
        let uid = 0;
        let this = Some(Process {
            uid,
            name: path.file_name().unwrap().to_string_lossy().into_owned(),
            path: path.to_string_lossy().into_owned(),
        });

        for (loopback, any) in [("127.0.0.1", "0.0.0.0"), ("::1", "::")] {
            let Ok(listener) = TcpListener::bind((loopback, 0)) else {
                assert_eq!(loopback, "::1", "there may be no IPv6 on this machine");
                continue;
            };
            let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            assert_eq!(lookup_process("tcp", stream.local_addr().unwrap()), this);

            // Bound to no address in particular, seen with the one it sends from.
            let socket = UdpSocket::bind((any, 0)).unwrap();
            let port = socket.local_addr().unwrap().port();
            let src = SocketAddr::new(loopback.parse().unwrap(), port);
            assert_eq!(lookup_process("udp", src), this);
        }
    }
}
