use anyhow::{Context, Result};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::Path;

use crate::config::TunConfig;

const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const TUNSETIFF: libc::c_ulong = 0x400454ca;

/// An open TUN device. Any thread may write packets to it.
pub struct TunDevice {
    file: File,
}

impl TunDevice {
    pub fn open(config: &TunConfig) -> Result<Self> {
        // mihomo compat: sing-tun's tun_linux.go — Android has it elsewhere.
        let path = match Path::new("/dev/tun").exists() {
            true => "/dev/tun",
            false => "/dev/net/tun",
        };
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
            .with_context(|| format!("failed to open {path}"))?;

        // Set up interface
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        let name_bytes = config.device.as_bytes();
        let copy_len = name_bytes.len().min(libc::IFNAMSIZ - 1);
        unsafe {
            std::ptr::copy_nonoverlapping(
                name_bytes.as_ptr(),
                ifr.ifr_name.as_mut_ptr() as *mut u8,
                copy_len,
            );
            ifr.ifr_ifru.ifru_flags = IFF_TUN | IFF_NO_PI;
        }

        let ret = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &ifr) };
        if ret < 0 {
            return Err(anyhow::anyhow!(
                "TUNSETIFF failed: {}",
                io::Error::last_os_error()
            ));
        }

        // Set MTU
        set_mtu(&config.device, config.mtu)?;

        // Bring interface up
        bring_up(&config.device)?;

        // Set IP address (mihomo/sing-tun always assigns, even with auto-route:false)
        if let Some(addr_str) = config.inet4_address.first() {
            set_address(&config.device, addr_str)?;
        }

        Ok(Self { file })
    }

    /// Read one IP packet, without waiting for it.
    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        (&self.file).read(buf)
    }

    /// Write one IP packet.
    pub fn write(&self, packet: &[u8]) -> io::Result<usize> {
        (&self.file).write(packet)
    }

    /// A stand-in, and the socket on which its packets come and go.
    #[cfg(test)]
    pub fn mock() -> (Self, std::os::unix::net::UnixDatagram) {
        let (ours, theirs) = std::os::unix::net::UnixDatagram::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        let file = File::from(std::os::fd::OwnedFd::from(ours));
        (Self { file }, theirs)
    }
}

impl AsRawFd for TunDevice {
    fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}

fn set_mtu(dev: &str, mtu: u32) -> Result<()> {
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if sock < 0 {
        return Err(anyhow::anyhow!("socket: {}", io::Error::last_os_error()));
    }
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    let name_bytes = dev.as_bytes();
    let copy_len = name_bytes.len().min(libc::IFNAMSIZ - 1);
    unsafe {
        std::ptr::copy_nonoverlapping(
            name_bytes.as_ptr(),
            ifr.ifr_name.as_mut_ptr() as *mut u8,
            copy_len,
        );
        ifr.ifr_ifru.ifru_mtu = mtu as i32;
        let ret = libc::ioctl(sock, libc::SIOCSIFMTU as _, &ifr);
        libc::close(sock);
        if ret < 0 {
            return Err(anyhow::anyhow!(
                "SIOCSIFMTU: {}",
                io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

fn bring_up(dev: &str) -> Result<()> {
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if sock < 0 {
        return Err(anyhow::anyhow!("socket: {}", io::Error::last_os_error()));
    }
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    let name_bytes = dev.as_bytes();
    let copy_len = name_bytes.len().min(libc::IFNAMSIZ - 1);
    unsafe {
        std::ptr::copy_nonoverlapping(
            name_bytes.as_ptr(),
            ifr.ifr_name.as_mut_ptr() as *mut u8,
            copy_len,
        );
        // Get current flags
        let ret = libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &ifr);
        if ret < 0 {
            libc::close(sock);
            return Err(anyhow::anyhow!(
                "SIOCGIFFLAGS: {}",
                io::Error::last_os_error()
            ));
        }
        ifr.ifr_ifru.ifru_flags |=
            libc::IFF_UP as libc::c_short | libc::IFF_RUNNING as libc::c_short;
        let ret = libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &ifr);
        libc::close(sock);
        if ret < 0 {
            return Err(anyhow::anyhow!(
                "SIOCSIFFLAGS: {}",
                io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

fn set_address(dev: &str, addr_cidr: &str) -> Result<()> {
    // Use ip command for simplicity - works on both full Linux and OpenWrt
    let output = std::process::Command::new("ip")
        .args(["addr", "add", addr_cidr, "dev", dev])
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        // Ignore "already exists" errors
        if !stderr.contains("RTNETLINK answers: File exists") {
            return Err(anyhow::anyhow!("ip addr add failed: {stderr}"));
        }
    }
    Ok(())
}
