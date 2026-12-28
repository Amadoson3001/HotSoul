use std::{
    collections::HashMap,
    net::Ipv4Addr,
    time::{Duration, Instant},
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
#[derive(Clone, Copy, Debug)]
pub struct Pool {
    pub start: u8,
    pub end: u8,
    pub hours: u32,
    pub dns: Ipv4Addr,
}
impl Pool {
    pub fn parse(a: &str, b: &str, h: &str, dns: &str) -> Result<Self> {
        let (Ok(start), Ok(end), Ok(hours), Ok(dns)) = (
            a.parse::<u8>(),
            b.parse::<u8>(),
            h.parse::<u32>(),
            dns.parse::<Ipv4Addr>(),
        ) else {
            return Err("Check the pool, hours and DNS IPv4.".into());
        };
        if start < 2 || end < start || end == 255 || !(1..=168).contains(&hours) {
            return Err("Use hosts 2–254 and 1–168 hours.".into());
        }
        if dns.is_unspecified() || dns.is_loopback() || dns.is_broadcast() || dns.is_multicast() {
            return Err("Enter a reachable DNS address.".into());
        }
        Ok(Self {
            start,
            end,
            hours,
            dns,
        })
    }
}
#[derive(Default)]
pub struct Leases(HashMap<[u8; 6], (u8, Instant, String)>);
impl Leases {
    pub fn contains(&self, mac: [u8; 6]) -> bool {
        self.0.contains_key(&mac)
    }
    pub fn hostname(&self, mac: [u8; 6]) -> Option<&str> {
        self.0
            .get(&mac)
            .map(|(_, _, name)| name.as_str())
            .filter(|s| !s.is_empty())
    }
    pub fn reply(&mut self, p: &[u8], gw: Ipv4Addr, pool: Pool) -> Option<Vec<u8>> {
        self.reply_with_dns(p, gw, pool, pool.dns)
    }
    /// Reply with an explicit DHCP option 6 DNS server (used by Corporate NAT
    /// to advertise the controlled gateway DNS relay).
    pub fn reply_with_dns(
        &mut self,
        p: &[u8],
        gw: Ipv4Addr,
        pool: Pool,
        dns: Ipv4Addr,
    ) -> Option<Vec<u8>> {
        if p.len() < 244
            || p[..4] != [1, 1, 6, 0]
            || p[236..240] != [99, 130, 83, 99]
            || p[24..28] != [0; 4]
        {
            return None;
        }
        let mac: [u8; 6] = p[28..34].try_into().ok()?;
        if mac[0] & 1 != 0 || mac == [0; 6] {
            return None;
        }
        let mut kind = 0;
        let mut request = None;
        let mut raw_hostname: Option<&[u8]> = None;
        let mut i = 240;
        while i < p.len() {
            let code = p[i];
            i += 1;
            if code == 255 {
                break;
            }
            if code == 0 {
                continue;
            }
            let n = *p.get(i)? as usize;
            i += 1;
            let end = i.checked_add(n)?;
            let v = p.get(i..end)?;
            i = end;
            match code {
                53 if n == 1 => kind = v[0],
                50 if n == 4 => request = Some(v),
                12 if n > 0 => raw_hostname = Some(v),
                54 if v != gw.octets() => return None,
                _ => {}
            }
        }
        let now = Instant::now();
        self.0.retain(|_, (_, expiry, _)| *expiry > now);
        if kind == 7 {
            self.0.remove(&mac);
            return None;
        }
        if kind != 1 && kind != 3 {
            return None;
        }
        let mut ip = gw.octets();
        let host = if kind == 3 {
            let requested = request.unwrap_or(&p[12..16]);
            let taken = self
                .0
                .iter()
                .any(|(key, (n, _, _))| *key != mac && *n == requested[3]);
            if requested[..3] != ip[..3]
                || !(pool.start..=pool.end).contains(&requested[3])
                || requested[3] == ip[3]
                || taken
            {
                let mut nak = vec![0u8; 300];
                nak[..3].copy_from_slice(&[2, 1, 6]);
                nak[4..8].copy_from_slice(&p[4..8]);
                nak[10] = 128;
                nak[28..34].copy_from_slice(&mac);
                nak[236..240].copy_from_slice(&p[236..240]);
                nak[240..245].copy_from_slice(&[53, 1, 6, 54, 4]);
                nak[245..249].copy_from_slice(&gw.octets());
                nak[249] = 255;
                return Some(nak);
            }
            requested[3]
        } else if let Some((host, _, _)) = self.0.get(&mac)
            && (pool.start..=pool.end).contains(host)
            && *host != ip[3]
        {
            *host
        } else {
            let mut used = [false; 256];
            used[ip[3] as usize] = true;
            for (key, (n, _, _)) in &self.0 {
                if *key != mac {
                    used[*n as usize] = true;
                }
            }
            (pool.start..=pool.end).find(|&h| !used[h as usize])?
        };
        ip[3] = host;
        let seconds = pool.hours * 3600;
        let hostname = raw_hostname.map(|v| {
            let mut s = String::with_capacity(v.len().min(32));
            for &b in v {
                if (32..=126).contains(&b) {
                    s.push(b as char);
                    if s.len() == 32 {
                        break;
                    }
                }
            }
            let start = s.len() - s.trim_start().len();
            let end = s.trim_end().len();
            if start >= end {
                s.clear();
            } else {
                s.truncate(end);
                if start > 0 {
                    s.drain(..start);
                }
            }
            s
        });
        let expiry = now + Duration::from_secs(if kind == 1 { 60 } else { u64::from(seconds) });
        match self.0.entry(mac) {
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert((host, expiry, hostname.unwrap_or_default()));
            }
            std::collections::hash_map::Entry::Occupied(mut e) => {
                let entry = e.get_mut();
                if kind == 3 || entry.0 != host {
                    entry.0 = host;
                    entry.1 = expiry;
                }
                if let Some(name) = hostname
                    && !name.is_empty()
                {
                    entry.2 = name;
                }
            }
        }
        let mut out = vec![0u8; 300];
        out[..3].copy_from_slice(&[2, 1, 6]);
        out[4..8].copy_from_slice(&p[4..8]);
        out[10] = p[10] & 0x80;
        if kind == 3 && p[12..16] == ip {
            out[12..16].copy_from_slice(&ip);
        }
        out[16..20].copy_from_slice(&ip);
        out[28..34].copy_from_slice(&mac);
        out[236..240].copy_from_slice(&p[236..240]);
        out[240..243].copy_from_slice(&[53, 1, if kind == 1 { 2 } else { 5 }]);
        let mut pos = 243;
        for (code, value) in [
            (54, gw.octets()),
            (51, seconds.to_be_bytes()),
            (1, [255, 255, 255, 0]),
            (3, gw.octets()),
            (6, dns.octets()),
        ] {
            out[pos] = code;
            out[pos + 1] = 4;
            out[pos + 2..pos + 6].copy_from_slice(&value);
            pos += 6;
        }
        out[pos] = 255;
        Some(out)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pool_bounds() {
        for (a, b, h) in [
            ("1", "30", "2"),
            ("3", "2", "1"),
            ("2", "255", "1"),
            ("2", "8", "0"),
            ("2", "8", "169"),
            ("x", "8", "12"),
        ] {
            assert!(Pool::parse(a, b, h, "1.1.1.1").is_err())
        }
        assert!(Pool::parse("2", "254", "168", "8.8.8.8").is_ok());
    }

    #[test]
    fn pool_rejects_unreachable_dns_addresses() {
        for dns in [
            "0.0.0.0",
            "127.0.0.1",
            "255.255.255.255",
            "224.0.0.1",
            "not-an-ip",
        ] {
            assert!(Pool::parse("10", "20", "12", dns).is_err(), "{dns}");
        }
    }
    #[test]
    fn offers_and_acks() {
        let gw = Ipv4Addr::new(192, 168, 137, 1);
        let pool = Pool::parse("10", "11", "4", "1.1.1.1").unwrap();
        let mut leases = Leases::default();
        let mut p = vec![0; 236];
        p[..3].copy_from_slice(&[1, 1, 6]);
        p[28] = 2;
        p.extend([99, 130, 83, 99, 53, 1, 1, 255]);
        for i in 0..p.len() - 1 {
            assert!(leases.reply(&p[..i], gw, pool).is_none())
        }
        let offer = leases.reply(&p, gw, pool).unwrap();
        assert_eq!(&offer[16..20], &[192, 168, 137, 10]);
        p[29] = 1;
        assert_eq!(leases.reply(&p, gw, pool).unwrap()[19], 11);
        p[242] = 3;
        p.pop();
        p.extend([50, 4, 192, 168, 137, 10, 12, 6]);
        p.extend(b"iPhone");
        p.push(255);
        let conflict = leases.reply(&p, gw, pool).unwrap();
        assert_eq!(conflict[242], 6);
        p[29] = 0;
        let ack = leases.reply(&p, gw, pool).unwrap();
        assert_eq!(ack[242], 5);
        assert!(ack.windows(6).any(|s| s == [6, 4, 1, 1, 1, 1]));
        assert_eq!(leases.hostname([2, 0, 0, 0, 0, 0]), Some("iPhone"));

        // Wrong-subnet INIT-REBOOT must receive DHCPNAK; wrong server-ID must be ignored.
        let mut reboot = vec![0; 236];
        reboot[..3].copy_from_slice(&[1, 1, 6]);
        reboot[28..34].copy_from_slice(&[2, 0, 0, 0, 0, 9]);
        reboot.extend([99, 130, 83, 99, 53, 1, 3, 50, 4, 10, 0, 0, 5, 255]);
        assert_eq!(leases.reply(&reboot, gw, pool).unwrap()[242], 6);
        reboot.pop();
        reboot.extend([54, 4, 10, 0, 0, 1, 255]);
        assert!(leases.reply(&reboot, gw, pool).is_none());

        // Pool narrowing must reallocate instead of offering an out-of-range lease.
        let narrowed = Pool::parse("20", "25", "4", "1.1.1.1").unwrap();
        let mut discover = vec![0; 236];
        discover[..3].copy_from_slice(&[1, 1, 6]);
        discover[28] = 2;
        discover.extend([99, 130, 83, 99, 53, 1, 1, 255]);
        let reoffered = leases.reply(&discover, gw, narrowed).unwrap();
        assert_eq!(reoffered[242], 2);
        assert_eq!(&reoffered[16..20], &[192, 168, 137, 20]);

        // Whitespace-only Option 12 hostname must not panic and must keep existing name.
        discover.pop();
        discover.extend([12, 3, b' ', b' ', b' ', 255]);
        assert!(leases.reply(&discover, gw, narrowed).is_some());
        assert_eq!(leases.hostname([2, 0, 0, 0, 0, 0]), Some("iPhone"));

        // Leading/trailing whitespace in Option 12 hostname must trim cleanly.
        let mut padded = vec![0; 236];
        padded[..3].copy_from_slice(&[1, 1, 6]);
        padded[28] = 2;
        padded.extend([99, 130, 83, 99, 53, 1, 1, 12, 9]);
        padded.extend(b"  Pixel  ");
        padded.push(255);
        assert!(leases.reply(&padded, gw, narrowed).is_some());
        assert_eq!(leases.hostname([2, 0, 0, 0, 0, 0]), Some("Pixel"));
    }
}
