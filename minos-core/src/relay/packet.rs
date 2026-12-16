//! Linux per-datagram local addresses. A wildcard socket must answer from
//! the IP advertised in ASSOCIATE, even on a multihomed router.
use socket2::{SockAddr, Socket};
use std::{
    io,
    mem::{self, size_of},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::AsRawFd,
};
use tokio::{io::Interest, net::UdpSocket};

pub(super) fn enable(s: &Socket, addr: SocketAddr) -> io::Result<()> {
    let (level, opt) = if addr.is_ipv6() {
        (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
    } else {
        (libc::IPPROTO_IP, libc::IP_PKTINFO)
    };
    let one: libc::c_int = 1;
    // SAFETY: kernel copies one live integer for either option.
    if unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            level,
            opt,
            (&one as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as _,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// Aligned for cmsghdr and for either in_pktinfo payload.
type Control = [usize; 16];
pub(super) async fn receive(
    s: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<Option<(usize, SocketAddr, IpAddr)>> {
    s.async_io(Interest::READABLE, || {
        let mut storage: Control = [0; 16];
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        // SAFETY: all buffers and the iovec outlive recvmsg. The socket is
        // IP-only and recvmsg initializes the SockAddr on success. Only read
        // complete, kernel-produced control data with matching tag and size.
        unsafe {
            let mut msg: libc::msghdr = mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = storage.as_mut_ptr().cast();
            msg.msg_controllen = size_of::<Control>() as _;
            let (n, peer) = SockAddr::try_init(|addr, len| {
                msg.msg_name = addr.cast();
                msg.msg_namelen = *len;
                let n = libc::recvmsg(s.as_raw_fd(), &mut msg, libc::MSG_DONTWAIT);
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
                *len = msg.msg_namelen;
                Ok(n as usize)
            })?;
            let Some(peer) = peer.as_socket() else {
                return Ok(None);
            };
            if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
                return Ok(None);
            }
            let hdr = libc::CMSG_FIRSTHDR(&msg);
            if hdr.is_null() {
                return Ok(None);
            }
            let ip = match ((*hdr).cmsg_level, (*hdr).cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_PKTINFO)
                    if (*hdr).cmsg_len as usize
                        == libc::CMSG_LEN(size_of::<libc::in_pktinfo>() as _) as usize =>
                {
                    let info = &*libc::CMSG_DATA(hdr).cast::<libc::in_pktinfo>();
                    IpAddr::V4(Ipv4Addr::from(info.ipi_addr.s_addr.to_ne_bytes()))
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO)
                    if (*hdr).cmsg_len as usize
                        == libc::CMSG_LEN(size_of::<libc::in6_pktinfo>() as _) as usize =>
                {
                    let info = &*libc::CMSG_DATA(hdr).cast::<libc::in6_pktinfo>();
                    IpAddr::V6(Ipv6Addr::from(info.ipi6_addr.s6_addr)).to_canonical()
                }
                _ => return Ok(None),
            };
            Ok(Some((n, peer, ip)))
        }
    })
    .await
}

pub(super) fn send(
    s: &UdpSocket,
    packet: &[u8],
    peer: SocketAddr,
    local: IpAddr,
) -> io::Result<()> {
    let mut storage: Control = [0; 16];
    let peer = SockAddr::from(peer);
    let mut iov = libc::iovec {
        iov_base: packet.as_ptr().cast_mut().cast(),
        iov_len: packet.len(),
    };
    let (level, opt, size) = match local {
        IpAddr::V4(_) => (
            libc::IPPROTO_IP,
            libc::IP_PKTINFO,
            size_of::<libc::in_pktinfo>(),
        ),
        IpAddr::V6(_) => (
            libc::IPPROTO_IPV6,
            libc::IPV6_PKTINFO,
            size_of::<libc::in6_pktinfo>(),
        ),
    };
    // SAFETY: aligned, zeroed ancillary storage fits header and payload.
    // sendmsg reads the live destination and byte slice without modifying them.
    unsafe {
        let mut msg: libc::msghdr = mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_name = peer.as_ptr().cast_mut().cast();
        msg.msg_namelen = peer.len();
        msg.msg_control = storage.as_mut_ptr().cast();
        let space = libc::CMSG_SPACE(size as _) as usize;
        assert!(space <= size_of::<Control>());
        msg.msg_controllen = space as _;
        let hdr = libc::CMSG_FIRSTHDR(&msg);
        (*hdr).cmsg_level = level;
        (*hdr).cmsg_type = opt;
        (*hdr).cmsg_len = libc::CMSG_LEN(size as _) as _;
        match local {
            IpAddr::V4(ip) => {
                (*libc::CMSG_DATA(hdr).cast::<libc::in_pktinfo>())
                    .ipi_spec_dst
                    .s_addr = u32::from_ne_bytes(ip.octets())
            }
            IpAddr::V6(ip) => {
                (*libc::CMSG_DATA(hdr).cast::<libc::in6_pktinfo>())
                    .ipi6_addr
                    .s6_addr = ip.octets()
            }
        }
        if libc::sendmsg(s.as_raw_fd(), &msg, libc::MSG_DONTWAIT) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
