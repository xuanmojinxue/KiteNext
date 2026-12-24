//! Lightweight dual-stack UDP `TPROXY` receiver (`IP_TRANSPARENT` +
//! `IP_RECVORIGDSTADDR` / `IPV6_RECVORIGDSTADDR`).
//!
//! Designed for unconnected multi-destination UDP (QUIC, DNS, VoIP, games)
//! without touching `bpf_skb_pull_data` or Qualcomm FISA `frag_list` skbs.

use anyhow::{Context, Result};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use tokio::io::unix::AsyncFd;

/// Bind a non-blocking dual-stack UDP socket configured with `IP_TRANSPARENT`
/// and `IP_RECVORIGDSTADDR` / `IPV6_RECVORIGDSTADDR`.
pub fn bind_tproxy_udp(addr: SocketAddr) -> Result<AsyncFd<OwnedFd>> {
    let is_v6 = addr.is_ipv6();
    let family = if is_v6 { libc::AF_INET6 } else { libc::AF_INET };
    let raw = unsafe {
        libc::socket(
            family,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error()).context("socket(SOCK_DGRAM)");
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let one: libc::c_int = 1;

    let set_opt = |level: libc::c_int, opt: libc::c_int, name: &str| -> Result<()> {
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                level,
                opt,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("setsockopt({name})"));
        }
        Ok(())
    };

    set_opt(libc::SOL_SOCKET, libc::SO_REUSEADDR, "SO_REUSEADDR")?;
    if is_v6 {
        set_opt(libc::SOL_IPV6, libc::IPV6_V6ONLY, "IPV6_V6ONLY")?;
        set_opt(libc::SOL_IPV6, libc::IPV6_TRANSPARENT, "IPV6_TRANSPARENT")?;
        set_opt(
            libc::SOL_IPV6,
            libc::IPV6_RECVORIGDSTADDR,
            "IPV6_RECVORIGDSTADDR",
        )?;
    } else {
        set_opt(libc::SOL_IP, libc::IP_TRANSPARENT, "IP_TRANSPARENT")?;
        set_opt(libc::SOL_IP, libc::IP_RECVORIGDSTADDR, "IP_RECVORIGDSTADDR")?;
    }

    let rc = match addr {
        SocketAddr::V4(v4) => {
            let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = v4.port().to_be();
            sa.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            };
            unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&sa as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sa.sin6_port = v6.port().to_be();
            sa.sin6_addr = libc::in6_addr {
                s6_addr: v6.ip().octets(),
            };
            unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&sa as *const libc::sockaddr_in6).cast(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    if rc != 0 {
        return Err(io::Error::last_os_error()).with_context(|| format!("bind({addr})"));
    }

    Ok(AsyncFd::new(fd)?)
}

/// Received UDP datagram metadata from a `TPROXY` socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TproxyDatagram {
    pub len: usize,
    pub src: SocketAddr,
    pub orig_dst: Option<SocketAddr>,
}

/// Decode a `sockaddr_in` or `sockaddr_in6` carried inside an `IP_ORIGDSTADDR`
/// or `IPV6_ORIGDSTADDR` ancillary control message.
pub unsafe fn parse_sockaddr_bytes(bytes: &[u8]) -> Option<SocketAddr> {
    if bytes.len() < std::mem::size_of::<libc::sa_family_t>() {
        return None;
    }
    let family = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<libc::sa_family_t>()) };
    if family == libc::AF_INET as libc::sa_family_t
        && bytes.len() >= std::mem::size_of::<libc::sockaddr_in>()
    {
        let sa = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<libc::sockaddr_in>()) };
        let ip = Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes());
        let port = u16::from_be(sa.sin_port);
        return Some(SocketAddr::new(IpAddr::V4(ip), port));
    }
    if family == libc::AF_INET6 as libc::sa_family_t
        && bytes.len() >= std::mem::size_of::<libc::sockaddr_in6>()
    {
        let sa = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<libc::sockaddr_in6>()) };
        let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
        let port = u16::from_be(sa.sin6_port);
        return Some(SocketAddr::new(IpAddr::V6(ip), port));
    }
    None
}

/// Receive one datagram along with its original destination (`ORIGDSTADDR`).
pub async fn recv_tproxy(socket: &AsyncFd<OwnedFd>, buf: &mut [u8]) -> io::Result<TproxyDatagram> {
    loop {
        let mut guard = socket.readable().await?;
        match guard.try_io(|inner| recv_tproxy_nonblock(inner.get_ref().as_raw_fd(), buf)) {
            Ok(result) => return result,
            Err(_would_block) => continue,
        }
    }
}

fn recv_tproxy_nonblock(fd: libc::c_int, buf: &mut [u8]) -> io::Result<TproxyDatagram> {
    let mut src_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut cmsg_buf = [0u8; 128];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&mut src_storage as *mut libc::sockaddr_storage).cast();
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_buf.len() as _;

    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }

    let src_bytes = unsafe {
        std::slice::from_raw_parts(
            (&src_storage as *const libc::sockaddr_storage).cast::<u8>(),
            msg.msg_namelen as usize,
        )
    };
    let src = unsafe { parse_sockaddr_bytes(src_bytes) }
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid peer sockaddr"))?;

    let mut orig_dst = None;
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while !cmsg.is_null() {
        let hdr = unsafe { &*cmsg };
        let is_orig_v4 = hdr.cmsg_level == libc::SOL_IP && hdr.cmsg_type == libc::IP_ORIGDSTADDR;
        let is_orig_v6 =
            hdr.cmsg_level == libc::SOL_IPV6 && hdr.cmsg_type == libc::IPV6_ORIGDSTADDR;
        if is_orig_v4 || is_orig_v6 {
            let data_ptr = unsafe { libc::CMSG_DATA(cmsg) };
            let hdr_len = unsafe { libc::CMSG_LEN(0) } as usize;
            let data_len = (hdr.cmsg_len as usize).saturating_sub(hdr_len);
            let data = unsafe { std::slice::from_raw_parts(data_ptr, data_len) };
            orig_dst = unsafe { parse_sockaddr_bytes(data) };
            break;
        }
        cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
    }

    Ok(TproxyDatagram {
        len: n as usize,
        src,
        orig_dst,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_ipv4_and_ipv6_origdst_sockaddrs() {
        let mut v4: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        v4.sin_family = libc::AF_INET as libc::sa_family_t;
        v4.sin_port = 53u16.to_be();
        v4.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes([8, 8, 8, 8]),
        };
        let v4_bytes = unsafe {
            std::slice::from_raw_parts(
                (&v4 as *const libc::sockaddr_in).cast::<u8>(),
                std::mem::size_of::<libc::sockaddr_in>(),
            )
        };
        assert_eq!(
            unsafe { parse_sockaddr_bytes(v4_bytes) },
            Some("8.8.8.8:53".parse().unwrap())
        );

        let mut v6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        v6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        v6.sin6_port = 443u16.to_be();
        v6.sin6_addr = libc::in6_addr {
            s6_addr: "2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap().octets(),
        };
        let v6_bytes = unsafe {
            std::slice::from_raw_parts(
                (&v6 as *const libc::sockaddr_in6).cast::<u8>(),
                std::mem::size_of::<libc::sockaddr_in6>(),
            )
        };
        assert_eq!(
            unsafe { parse_sockaddr_bytes(v6_bytes) },
            Some("[2001:4860:4860::8888]:443".parse().unwrap())
        );
    }
}
