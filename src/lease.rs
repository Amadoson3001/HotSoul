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
        let mut hostname = String::new();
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
            let v = p.get(i..i + n)?;
            i += n;
            match code {
                53 if n == 1 => kind = v[0],
                50 if n == 4 => request = Some(v),
                12 if n > 0 => {
                    hostname = v
                        .iter()
                        .copied()
                        .filter(|b| (32..=126).contains(b))
                        .take(32)
                        .map(|b| b as char)
                        .collect::<String>()
                        .trim()
                        .to_string();
                }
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
        let free = |host: &u8| {
            *host != ip[3]
                && !self
                    .0
                    .iter()
                    .any(|(key, (n, _, _))| *key != mac && n == host)
        };
        let host = if kind == 3 {
            let requested = request.unwrap_or(&p[12..16]);
            if requested[..3] != ip[..3]
                || !(pool.start..=pool.end).contains(&requested[3])
                || !free(&requested[3])
            {
                let mut nak = vec![0u8; 240];
                nak[..3].copy_from_slice(&[2, 1, 6]);
                nak[4..8].copy_from_slice(&p[4..8]);
                nak[10] = 128;
                nak[28..34].copy_from_slice(&mac);
                nak[236..].copy_from_slice(&p[236..240]);
                nak.extend([53, 1, 6, 54, 4]);
                nak.extend(gw.octets());
                nak.push(255);
                nak.resize(300, 0);
                return Some(nak);
            }
            requested[3]
        } else if let Some((host, _, _)) = self.0.get(&mac) {
            *host
        } else {
            (pool.start..=pool.end).find(free)?
        };
        ip[3] = host;
        let seconds = pool.hours * 3600;
        let existing_name = self
            .0
            .get(&mac)
            .map(|(_, _, n)| n.clone())
            .unwrap_or_default();
        let final_name = if !hostname.is_empty() {
            hostname
        } else {
            existing_name
        };
        if kind == 3 || !self.0.contains_key(&mac) {
            self.0.insert(
                mac,
                (
                    host,
                    now + Duration::from_secs(if kind == 1 { 60 } else { seconds.into() }),
                    final_name,
                ),
            );
        } else if !final_name.is_empty()
            && let Some(entry) = self.0.get_mut(&mac)
        {
            entry.2 = final_name;
        }
        let mut out = vec![0u8; 240];
        out[..3].copy_from_slice(&[2, 1, 6]);
        out[4..8].copy_from_slice(&p[4..8]);
        out[10] = p[10] & 0x80;
        if kind == 3 && p[12..16] == ip {
            out[12..16].copy_from_slice(&ip);
        }
        out[16..20].copy_from_slice(&ip);
        out[28..34].copy_from_slice(&mac);
        out[236..].copy_from_slice(&p[236..240]);
        out.extend([53, 1, if kind == 1 { 2 } else { 5 }]);
        for (code, value) in [
            (54, gw.octets()),
            (51, seconds.to_be_bytes()),
            (1, [255, 255, 255, 0]),
            (3, gw.octets()),
            (6, pool.dns.octets()),
        ] {
            out.extend([code, 4]);
            out.extend(value);
        }
        out.push(255);
        out.resize(300, 0);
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
        ] {
            assert!(Pool::parse(a, b, h, "1.1.1.1").is_err())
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
    }
}
