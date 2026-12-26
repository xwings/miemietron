use std::net::{IpAddr, SocketAddr};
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
///
/// Strategy (Linux only):
/// 1. Parse /proc/net/{tcp,udp} (or tcp6, udp6) to find the inode of the socket
///    and whose it is.
/// 2. Scan /proc/*/fd/ symlinks to find which PID owns that inode.
/// 3. Read /proc/{pid}/exe to get the process executable path.
pub fn lookup_process(network: &str, src: SocketAddr) -> Option<Process> {
    #[cfg(target_os = "linux")]
    {
        lookup_process_linux(network, src)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (network, src);
        None
    }
}

#[cfg(target_os = "linux")]
fn lookup_process_linux(network: &str, src: SocketAddr) -> Option<Process> {
    let (uid, inode) = find_socket(network, src)?;
    let pid = find_pid_by_inode(inode)?;
    let path = read_process_exe(pid)?;
    let name = Path::new(&path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.clone());

    Some(Process { uid, name, path })
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};

    #[test]
    fn finds_the_owner_of_a_socket() {
        let path = std::env::current_exe().unwrap();
        let this = Some(Process {
            uid: unsafe { libc::getuid() },
            name: path.file_name().unwrap().to_string_lossy().into_owned(),
            path: path.to_string_lossy().into_owned(),
        });

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        assert_eq!(lookup_process("tcp", stream.local_addr().unwrap()), this);

        // Bound to no address in particular, seen with the one it sends from.
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        let src = SocketAddr::from(([127, 0, 0, 1], socket.local_addr().unwrap().port()));
        assert_eq!(lookup_process("udp", src), this);
    }
}
