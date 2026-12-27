//! What the core asks of Windows.

use std::ffi::c_void;
use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::os::windows::io::AsRawSocket;
use std::ptr::{from_ref, null, null_mut};
use std::time::SystemTime;

use chrono::{DateTime, Datelike, Timelike, Utc};
use socket2::Socket;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, NO_ERROR, SYSTEMTIME,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex, GetAdaptersAddresses,
    GetExtendedTcpTable, GetExtendedUdpTable, GAA_FLAG_INCLUDE_GATEWAYS, IP_ADAPTER_ADDRESSES_LH,
    MIB_TCP_STATE_ESTAB, TCP_TABLE_OWNER_PID_CONNECTIONS, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{
    setsockopt, WSAIoctl, AF_INET, AF_INET6, AF_UNSPEC, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF,
    IP_UNICAST_IF, SIO_UDP_CONNRESET, SIO_UDP_NETRESET, SOCKADDR_IN, SOCKADDR_IN6, SOCKET,
    SOCKET_ADDRESS,
};
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::SystemInformation::SetSystemTime;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

/// The addresses the network adapters have.
pub fn addresses() -> io::Result<Vec<IpAddr>> {
    let mut addresses = Vec::new();
    for_each_adapter(|adapter| {
        // SAFETY: the adapter points to entries that are there as long as it is.
        let entries = unsafe { entries(adapter.FirstUnicastAddress, |entry| entry.Next) };
        let of_adapter = entries.filter_map(|entry| unsafe { socket_address(&entry.Address) });
        addresses.extend(of_adapter.map(|address| address.ip()));
    })?;
    Ok(addresses)
}

/// The nameservers of the network adapters that lead somewhere.
///
/// mihomo compat: dns/system_windows.go dnsReadConfig.
pub fn nameservers() -> io::Result<Vec<SocketAddr>> {
    let mut servers = Vec::new();
    for_each_adapter(|adapter| {
        if adapter.OperStatus != IfOperStatusUp || adapter.FirstGatewayAddress.is_null() {
            return;
        }
        // SAFETY: the adapter points to entries that are there as long as it is.
        for entry in unsafe { entries(adapter.FirstDnsServerAddress, |entry| entry.Next) } {
            let Some(mut server) = (unsafe { socket_address(&entry.Address) }) else {
                continue;
            };
            // Windows makes these up where nobody set any.
            let is_made_up =
                matches!(server.ip(), IpAddr::V6(ip) if ip.octets().starts_with(&[0xfe, 0xc0]));
            server.set_port(53);
            if !is_made_up && !servers.contains(&server) {
                servers.push(server);
            }
        }
    })?;
    Ok(servers)
}

fn for_each_adapter(mut see: impl FnMut(&IP_ADAPTER_ADDRESSES_LH)) -> io::Result<()> {
    // SAFETY: the buffer has the length it is said to have.
    let list = filled(|buffer, len| unsafe {
        let flags = GAA_FLAG_INCLUDE_GATEWAYS;
        GetAdaptersAddresses(AF_UNSPEC.into(), flags, null(), buffer.cast(), len)
    })?;
    // SAFETY: the list begins with an adapter, and points nowhere but into itself.
    let adapters = unsafe { entries(list.as_ptr().cast(), |a: &IP_ADAPTER_ADDRESSES_LH| a.Next) };
    adapters.for_each(|adapter| see(adapter));
    Ok(())
}

/// The program that has the socket `src` of a `network`, "tcp" or "udp".
///
/// mihomo compat: component/process/process_windows.go.
pub fn owner_of(network: &str, src: SocketAddr) -> Option<String> {
    let is_tcp = network == "tcp";
    let (family, ip) = match src.ip() {
        IpAddr::V4(ip) => (AF_INET, ip.octets().to_vec()),
        IpAddr::V6(ip) => (AF_INET6, ip.octets().to_vec()),
    };
    // SAFETY: the buffer has the length it is said to have.
    let table = filled(|buffer, len| unsafe {
        match is_tcp {
            true => {
                let class = TCP_TABLE_OWNER_PID_CONNECTIONS;
                GetExtendedTcpTable(buffer, len, 0, family.into(), class, 0)
            }
            false => GetExtendedUdpTable(buffer, len, 0, family.into(), UDP_TABLE_OWNER_PID, 0),
        }
    })
    .ok()?;
    // SAFETY: numbers are bytes as well.
    let (_, table, _) = unsafe { table.align_to::<u8>() };

    // How long a row is, and where in it there are the address, the port, the
    // process and the state: MIB_TCPROW_OWNER_PID, MIB_TCP6ROW_OWNER_PID,
    // MIB_UDPROW_OWNER_PID and MIB_UDP6ROW_OWNER_PID.
    let (len, ip_at, port_at, pid_at, state_at) = match (is_tcp, family) {
        (true, AF_INET) => (24, 4, 8, 20, Some(0)),
        (true, _) => (56, 0, 20, 52, Some(48)),
        (false, AF_INET) => (12, 0, 4, 8, None),
        (false, _) => (28, 0, 20, 24, None),
    };
    let number = |bytes: &[u8], at: usize| {
        let bytes = bytes[at..].first_chunk().copied();
        u32::from_ne_bytes(bytes.unwrap_or_default())
    };
    let mut rows = table[4..].chunks_exact(len).take(number(table, 0) as usize);
    let row = rows.find(|row| {
        let local = &row[ip_at..][..ip.len()];
        // A UDP socket usually sends from no address in particular.
        let is_any = !is_tcp && local.iter().all(|byte| *byte == 0);
        state_at.is_none_or(|at| number(row, at) == MIB_TCP_STATE_ESTAB as u32)
            && row[port_at..][..2] == src.port().to_be_bytes()
            && (local == ip || is_any)
    })?;
    match number(row, pid_at) {
        0 => Some(":System Idle Process".to_string()),
        4 => Some(":System".to_string()),
        pid => path_of(pid),
    }
}

fn path_of(pid: u32) -> Option<String> {
    // The longest path there can be.
    let mut path = vec![0; 32_768];
    let mut len = path.len() as u32;
    // SAFETY: `path` has room for `len` characters.
    let is_known = unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let format = PROCESS_NAME_WIN32;
        let is_known = QueryFullProcessImageNameW(process, format, path.as_mut_ptr(), &mut len);
        CloseHandle(process);
        is_known
    };
    (is_known != 0).then(|| String::from_utf16_lossy(&path[..len as usize]))
}

/// The memory this process takes, in bytes.
pub fn working_set() -> u64 {
    let mut counters = PROCESS_MEMORY_COUNTERS::default();
    let len = size_of_val(&counters) as u32;
    // SAFETY: `counters` has the length it is said to have.
    unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, len) };
    counters.WorkingSetSize as u64
}

/// Set the clock of the system.
pub fn set_clock(time: SystemTime) -> io::Result<()> {
    let time = DateTime::<Utc>::from(time);
    let time = SYSTEMTIME {
        wYear: time.year() as u16,
        wMonth: time.month() as u16,
        wDayOfWeek: 0,
        wDay: time.day() as u16,
        wHour: time.hour() as u16,
        wMinute: time.minute() as u16,
        wSecond: time.second() as u16,
        wMilliseconds: time.timestamp_subsec_millis() as u16,
    };
    // SAFETY: `time` is valid for the duration of the call.
    match unsafe { SetSystemTime(&time) } {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

/// Have `socket` leave for `remote` through the network adapter called `name`.
///
/// mihomo compat: component/dialer/bind_windows.go.
pub fn bind_to_adapter(socket: &Socket, name: &str, remote: IpAddr) -> io::Result<()> {
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let (mut luid, mut index) = (NET_LUID_LH::default(), 0);
    // SAFETY: the name ends with a zero, and the others are there to be written.
    let is_known = unsafe {
        ConvertInterfaceAliasToLuid(name.as_ptr(), &mut luid) == NO_ERROR
            && ConvertInterfaceLuidToIndex(&luid, &mut index) == NO_ERROR
    };
    if !is_known {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "interface not found",
        ));
    }

    let set = |level, option, index: u32| {
        let (socket, index) = (socket.as_raw_socket() as SOCKET, index.to_ne_bytes());
        // SAFETY: `index` has the length it is said to have.
        match unsafe { setsockopt(socket, level, option, index.as_ptr(), index.len() as i32) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    };
    // A socket for both families wants to be told twice, and the adapter may
    // have no address of the other one.
    let ipv6 = set(IPPROTO_IPV6, IPV6_UNICAST_IF, index);
    let ipv4 = set(IPPROTO_IP, IP_UNICAST_IF, index.to_be());
    match remote {
        IpAddr::V4(_) => ipv4,
        IpAddr::V6(_) => ipv6,
    }
}

/// Have a UDP socket tell of what it receives, and not in its place that
/// something it sent did not arrive. A system that cannot do so, as Wine, goes
/// on telling.
///
/// mihomo compat: Go's net/fd_windows.go init.
pub fn ignore_undelivered(socket: &Socket) {
    let socket = socket.as_raw_socket() as SOCKET;
    let no = 0u32;
    let (no_at, len) = (from_ref(&no).cast(), size_of_val(&no) as u32);
    for report in [SIO_UDP_CONNRESET, SIO_UDP_NETRESET] {
        let (none, mut written) = (null_mut(), 0);
        // SAFETY: `no` has the length it is said to have, and nothing is waited for.
        unsafe {
            WSAIoctl(
                socket,
                report,
                no_at,
                len,
                none,
                0,
                &mut written,
                null_mut(),
                None,
            )
        };
    }
}

/// What `call` fills a buffer with. As long as that is too small, `call` says so
/// and how many bytes there are.
fn filled(mut call: impl FnMut(*mut c_void, &mut u32) -> u32) -> io::Result<Vec<u64>> {
    let mut len = 16 * 1024;
    loop {
        // Aligned for everything there may be in it.
        let mut buffer = vec![0u64; (len as usize).div_ceil(size_of::<u64>())];
        match call(buffer.as_mut_ptr().cast(), &mut len) {
            NO_ERROR => return Ok(buffer),
            ERROR_BUFFER_OVERFLOW | ERROR_INSUFFICIENT_BUFFER => {}
            error => return Err(io::Error::from_raw_os_error(error as i32)),
        }
    }
}

/// The entries of a list, of which each points to the next.
///
/// # Safety
///
/// `first` and what `next` returns are null, or valid as long as the list is used.
unsafe fn entries<'a, T: 'a>(
    first: *const T,
    next: impl Fn(&T) -> *mut T,
) -> impl Iterator<Item = &'a T> {
    std::iter::successors(first.as_ref(), move |entry| unsafe { next(entry).as_ref() })
}

/// # Safety
///
/// `address` points to one of the family it says it is of.
unsafe fn socket_address(address: &SOCKET_ADDRESS) -> Option<SocketAddr> {
    let address = address.lpSockaddr;
    match (*address).sa_family {
        AF_INET => {
            let address = *address.cast::<SOCKADDR_IN>();
            let ip = address.sin_addr.S_un.S_addr.to_ne_bytes();
            Some(SocketAddr::new(ip.into(), 0))
        }
        AF_INET6 => {
            let address = *address.cast::<SOCKADDR_IN6>();
            let (ip, scope) = (address.sin6_addr.u.Byte, address.Anonymous.sin6_scope_id);
            Some(SocketAddrV6::new(ip.into(), 0, 0, scope).into())
        }
        _ => None,
    }
}
