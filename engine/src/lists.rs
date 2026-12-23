//! Lists of networks, for clients that are let through holds or refused.

use std::net::{IpAddr, Ipv6Addr};

/// Ranges of addresses, sorted and apart from each other. IPv4 and IPv6 are
/// kept separate, so `::/0` does not mean every IPv4 client.
#[derive(Default)]
pub struct List {
    v4: Vec<(u128, u128)>,
    v6: Vec<(u128, u128)>,
}

fn number(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(a) => u32::from(a).into(),
        IpAddr::V6(a) => a.into(),
    }
}

fn joined(mut all: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    all.sort_unstable();
    let mut out: Vec<(u128, u128)> = Vec::with_capacity(all.len());
    for (from, to) in all {
        match out.last_mut() {
            Some(last) if from <= last.1.saturating_add(1) => last.1 = last.1.max(to),
            _ => out.push((from, to)),
        }
    }
    out
}

impl List {
    /// One network per line; `#` starts a comment.
    pub fn add(&mut self, text: &str) -> Result<(), String> {
        for (n, line) in text.lines().enumerate() {
            let net = line.split('#').next().unwrap_or("").trim();
            if net.is_empty() {
                continue;
            }
            let (ip, bits) = crate::seclang::parse_net(net).map_err(|e| format!("line {}: {e}", n + 1))?;
            // ::ffff:a.b.c.d is another way to write an IPv4 address.
            let (ip, bits) = match ip {
                IpAddr::V6(a) if bits >= 96 => a.to_ipv4_mapped().map_or((ip, bits), |a| (a.into(), bits - 96)),
                _ => (ip, bits),
            };
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let rest = if bits == 0 && max == 128 { u128::MAX } else { (1 << (max - bits as u32)) - 1 };
            let from = number(ip) & !rest;
            if ip.is_ipv4() { &mut self.v4 } else { &mut self.v6 }.push((from, from | rest));
        }
        self.v4 = joined(std::mem::take(&mut self.v4));
        self.v6 = joined(std::mem::take(&mut self.v6));
        Ok(())
    }

    /// IPv4 addresses are given as `::ffff:a.b.c.d`.
    pub fn has(&self, addr: Ipv6Addr) -> bool {
        let (ranges, n) = match addr.to_ipv4_mapped() {
            Some(a) => (&self.v4, number(a.into())),
            None => (&self.v6, addr.into()),
        };
        ranges.partition_point(|r| r.0 <= n).checked_sub(1).is_some_and(|i| n <= ranges[i].1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_exactly_what_is_listed() {
        let mut l = List::default();
        l.add("192.0.2.0/25 # office\n\n# all\n192.0.2.128/25\n198.51.100.7\n198.51.100.9/31\n2001:db8:1::/48\n203.0.113.255").unwrap();
        l.add("192.0.2.64/26").unwrap();
        assert_eq!(l.v4.len(), 3); // neighbours are joined
        for (ip, want) in [("192.0.1.255", false), ("192.0.2.0", true), ("192.0.2.200", true), ("192.0.3.0", false), ("198.51.100.6", false), ("198.51.100.7", true),
            ("198.51.100.8", true), ("198.51.100.9", true), ("198.51.100.10", false), ("203.0.113.255", true), ("255.255.255.255", false), ("0.0.0.0", false)] {
            let IpAddr::V4(a) = ip.parse().unwrap() else { unreachable!() };
            assert_eq!(l.has(a.to_ipv6_mapped()), want, "{ip}");
        }
        for (ip, want) in [("2001:db8:1::", true), ("2001:db8:1:ffff:ffff:ffff:ffff:ffff", true), ("2001:db8:2::", false), ("2001:db8:0:ffff::1", false), ("::", false)] {
            assert_eq!(l.has(ip.parse().unwrap()), want, "{ip}");
        }
        assert_eq!(l.add("192.0.2.1\n192.0.2.300").unwrap_err(), "line 2: bad network 192.0.2.300");
        assert!(l.add("192.0.2.0/33").is_err());
    }

    #[test]
    fn mapped_addresses_are_ipv4() {
        let mut l = List::default();
        l.add("::ffff:192.0.2.0/120\n::ffff:198.51.100.7").unwrap();
        for (ip, want) in [("::ffff:192.0.2.9", true), ("::ffff:198.51.100.7", true), ("::ffff:198.51.100.8", false), ("::192.0.2.9", false)] {
            assert_eq!(l.has(ip.parse().unwrap()), want, "{ip}");
        }
    }

    #[test]
    fn whole_address_families_are_apart() {
        let (mut six, mut four) = (List::default(), List::default());
        six.add("::/0").unwrap();
        four.add("0.0.0.0/0").unwrap();
        let (a, b): (Ipv6Addr, Ipv6Addr) = ("::ffff:192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap());
        assert_eq!((six.has(a), six.has(b), four.has(a), four.has(b)), (false, true, true, false));
    }
}
