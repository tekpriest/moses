use std::{
    collections::BTreeSet,
    ffi::{CString, c_char, c_void},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};

const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_SERVICE_FLAGS_MORE_COMING: u32 = 1;
const DNS_SERVICE_PROTOCOL_IPV4: u32 = 1;
const DNS_SERVICE_PROTOCOL_IPV6: u32 = 2;

type DnsServiceRef = *mut c_void;
type DnsServiceCallback = unsafe extern "C" fn(
    DnsServiceRef,
    u32,
    u32,
    i32,
    *const c_char,
    *const libc::sockaddr,
    u32,
    *mut c_void,
);

#[link(name = "System")]
unsafe extern "C" {
    fn DNSServiceGetAddrInfo(
        service_ref: *mut DnsServiceRef,
        flags: u32,
        interface_index: u32,
        protocol: u32,
        hostname: *const c_char,
        callback: DnsServiceCallback,
        context: *mut c_void,
    ) -> i32;
    fn DNSServiceRefSockFD(service_ref: DnsServiceRef) -> i32;
    fn DNSServiceProcessResult(service_ref: DnsServiceRef) -> i32;
    fn DNSServiceRefDeallocate(service_ref: DnsServiceRef);
}

#[derive(Default)]
struct ResolveContext {
    complete: bool,
    error: Option<i32>,
    addresses: BTreeSet<IpAddr>,
    ttl: Option<u32>,
}

struct DnsServiceHandle(DnsServiceRef);

impl Drop for DnsServiceHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this handle was initialized by DNSServiceGetAddrInfo and is deallocated
            // exactly once after all synchronous DNSServiceProcessResult calls have returned.
            unsafe { DNSServiceRefDeallocate(self.0) };
        }
    }
}

pub(super) fn resolve(hostname: &str, interface: &str) -> Result<(Vec<IpAddr>, u32)> {
    let interface_name = CString::new(interface).context("interface name contains a NUL byte")?;
    // SAFETY: interface_name is a valid NUL-terminated interface name.
    let interface_index = unsafe { libc::if_nametoindex(interface_name.as_ptr()) };
    if interface_index == 0 {
        bail!("could not find active network interface {interface}");
    }
    let hostname = CString::new(hostname).context("DNS name contains a NUL byte")?;
    let mut context = ResolveContext::default();
    let mut raw_service_ref = ptr::null_mut();

    // SAFETY: all pointers remain valid for the duration of the synchronous processing loop;
    // the callback only stores copied addresses and TTLs in `context`.
    let error = unsafe {
        DNSServiceGetAddrInfo(
            &mut raw_service_ref,
            0,
            interface_index,
            DNS_SERVICE_PROTOCOL_IPV4 | DNS_SERVICE_PROTOCOL_IPV6,
            hostname.as_ptr(),
            get_addr_info_reply,
            (&mut context as *mut ResolveContext).cast(),
        )
    };
    let service = DnsServiceHandle(raw_service_ref);
    if error != 0 {
        bail!("macOS DNS-SD could not start interface-scoped lookup (error {error})");
    }
    if service.0.is_null() {
        bail!("macOS DNS-SD returned an empty query handle");
    }

    // SAFETY: service is a live DNSServiceRef returned by DNSServiceGetAddrInfo.
    let socket = unsafe { DNSServiceRefSockFD(service.0) };
    if socket < 0 {
        bail!("macOS DNS-SD returned an invalid query socket");
    }
    let deadline = Instant::now() + DNS_QUERY_TIMEOUT;
    loop {
        if context.complete {
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!("timed out resolving {hostname:?} on {interface}");
        }
        let timeout_millis = remaining.as_millis().min(i32::MAX as u128) as i32;
        let mut descriptor = libc::pollfd {
            fd: socket,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: descriptor points to one initialized pollfd and remains valid for this call.
        let ready = unsafe { libc::poll(&mut descriptor, 1, timeout_millis) };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error).context("could not wait for macOS DNS-SD response");
        }
        if ready == 0 {
            bail!("timed out resolving {hostname:?} on {interface}");
        }
        if descriptor.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
            bail!("macOS DNS-SD query socket failed for {hostname:?}");
        }
        // SAFETY: the live DNSServiceRef is owned by `service` and remains valid until return.
        let error = unsafe { DNSServiceProcessResult(service.0) };
        if error != 0 {
            bail!("macOS DNS-SD query failed for {hostname:?} (error {error})");
        }
    }

    if let Some(error) = context.error {
        bail!("macOS DNS-SD lookup failed for {hostname:?} (error {error})");
    }
    if context.addresses.is_empty() {
        bail!("macOS DNS-SD returned no IPv4 or IPv6 addresses for {hostname:?}");
    }
    let ttl = context
        .ttl
        .context("macOS DNS-SD returned addresses without a DNS TTL")?;
    Ok((context.addresses.into_iter().collect(), ttl))
}

unsafe extern "C" fn get_addr_info_reply(
    _service_ref: DnsServiceRef,
    flags: u32,
    _interface_index: u32,
    error: i32,
    _hostname: *const c_char,
    address: *const libc::sockaddr,
    ttl: u32,
    context: *mut c_void,
) {
    if context.is_null() {
        return;
    }
    // SAFETY: the callback context points to a live ResolveContext on the caller's stack. The
    // callback is invoked synchronously by DNSServiceProcessResult on that same thread.
    let context = unsafe { &mut *context.cast::<ResolveContext>() };
    if error != 0 {
        context.error = Some(error);
        context.complete = true;
        return;
    }
    if !address.is_null()
        && let Some(address) = parse_socket_address(address)
    {
        context.addresses.insert(address);
        context.ttl = Some(context.ttl.map_or(ttl, |current| current.min(ttl)));
    }
    if flags & DNS_SERVICE_FLAGS_MORE_COMING == 0 {
        context.complete = true;
    }
}

fn parse_socket_address(address: *const libc::sockaddr) -> Option<IpAddr> {
    if address.is_null() {
        return None;
    }
    // SAFETY: DNS-SD supplies a valid sockaddr pointer for the duration of this callback, and the
    // family determines which sockaddr layout is safe to copy.
    unsafe {
        match (*address).sa_family as i32 {
            libc::AF_INET => {
                let address = address.cast::<libc::sockaddr_in>().read_unaligned();
                Some(IpAddr::V4(Ipv4Addr::from(
                    address.sin_addr.s_addr.to_ne_bytes(),
                )))
            }
            libc::AF_INET6 => {
                let address = address.cast::<libc::sockaddr_in6>().read_unaligned();
                Some(IpAddr::V6(Ipv6Addr::from(address.sin6_addr.s6_addr)))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        ptr,
    };

    use super::parse_socket_address;

    #[test]
    fn parses_dns_sd_ipv4_and_ipv6_sockaddrs() {
        let ipv4 = libc::sockaddr_in {
            sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
            sin_family: libc::AF_INET as u8,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes([203, 0, 113, 9]),
            },
            sin_zero: [0; 8],
        };
        assert_eq!(
            parse_socket_address((&ipv4 as *const libc::sockaddr_in).cast()),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)))
        );

        let ipv6 = libc::sockaddr_in6 {
            sin6_len: std::mem::size_of::<libc::sockaddr_in6>() as u8,
            sin6_family: libc::AF_INET6 as u8,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: libc::in6_addr {
                s6_addr: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
            },
            sin6_scope_id: 0,
        };
        assert_eq!(
            parse_socket_address((&ipv6 as *const libc::sockaddr_in6).cast()),
            Some(IpAddr::V6("2001:db8::9".parse::<Ipv6Addr>().unwrap()))
        );
        assert_eq!(parse_socket_address(ptr::null()), None);
    }
}
