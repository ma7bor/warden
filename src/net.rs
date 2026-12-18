//! Addresses and CIDR blocks.

use std::net::IpAddr;

/// An address block. Invariant (checked by [`Cidr::new`]): the prefix fits the
/// family, host bits are zero, and an IPv4 block is never written as an
/// IPv4-mapped IPv6 block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn new(addr: IpAddr, prefix: u8) -> Option<Cidr> {
        if canonical(addr) != addr || prefix > max_prefix(addr) {
            return None;
        }
        if bits(addr) & !mask(addr, prefix) != 0 {
            return None;
        }
        Some(Cidr { addr, prefix })
    }

    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Whether `ip` is inside the block. IPv4-mapped IPv6 addresses are
    /// treated as the IPv4 address they carry, so `::ffff:10.0.0.5` is
    /// inside `10.0.0.0/24`.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        ip.is_ipv4() == self.addr.is_ipv4() && bits(ip) & mask(ip, self.prefix) == bits(self.addr)
    }
}

/// The address a connection really goes to: IPv4-mapped IPv6 becomes IPv4.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
        IpAddr::V4(_) => ip,
    }
}

fn max_prefix(ip: IpAddr) -> u8 {
    if ip.is_ipv4() {
        32
    } else {
        128
    }
}

fn bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(u32::from(v4)),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

/// Network mask for `prefix` in the family of `ip`; a too-large prefix
/// saturates to all ones instead of overflowing.
fn mask(ip: IpAddr, prefix: u8) -> u128 {
    let width = u32::from(max_prefix(ip));
    let prefix = u32::from(prefix).min(width);
    let host = width - prefix;
    let ones = if width == 128 {
        u128::MAX
    } else {
        (1u128 << width) - 1
    };
    // checked_shl: a shift by 128 (prefix 0 on IPv6) would overflow.
    ones & ones.checked_shl(host).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn rejects_host_bits_and_bad_prefixes() {
        assert!(Cidr::new(ip("10.0.0.1"), 24).is_none());
        assert!(Cidr::new(ip("10.0.0.0"), 33).is_none());
        assert!(Cidr::new(ip("::ffff:10.0.0.0"), 120).is_none());
        assert!(Cidr::new(ip("10.0.0.0"), 24).is_some());
    }

    #[test]
    fn prefix_zero_and_full() {
        let all4 = Cidr::new(ip("0.0.0.0"), 0).unwrap();
        let all6 = Cidr::new(ip("::"), 0).unwrap();
        assert!(all4.contains(ip("255.255.255.255")));
        assert!(!all4.contains(ip("2001:db8::1")));
        assert!(all6.contains(ip("2001:db8::1")));
        let one = Cidr::new(ip("2001:db8::1"), 128).unwrap();
        assert!(one.contains(ip("2001:db8::1")));
        assert!(!one.contains(ip("2001:db8::2")));
    }

    #[test]
    fn mapped_ipv6_is_its_ipv4() {
        let block = Cidr::new(ip("10.0.0.0"), 24).unwrap();
        assert!(block.contains(ip("::ffff:10.0.0.5")));
    }
}
