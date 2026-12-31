//! Check an explicitly selected Ethernet path without blocking the packet loop.
use hotsoul_core::gateway::{Gateway, Uplink};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};

const RETRY: Duration = Duration::from_secs(15);

// An unanswered or refused connection isn't evidence of a Windows policy block.
fn check(mut connect: impl FnMut(SocketAddr) -> io::Result<()>) -> Option<bool> {
    let mut denied = true;
    for ip in [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)] {
        match connect((ip, 443).into()) {
            Ok(()) => return Some(false),
            Err(e) => {
                denied &=
                    e.kind() == io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(10013);
            }
        }
    }
    denied.then_some(true)
}

fn probe(wan: Uplink) -> Option<bool> {
    check(|address| {
        wan.bound_socket(socket2::Type::STREAM)?
            .connect_timeout(&address.into(), Duration::from_millis(900))
    })
}

#[derive(Default)]
pub(super) struct EthernetCheck {
    path: Option<(Uplink, Option<Uplink>)>,
    last: Option<Instant>,
    pending: Option<thread::JoinHandle<Option<bool>>>,
}

impl EthernetCheck {
    fn due(&mut self, now: Instant, wan: Uplink, warp: Option<Uplink>, blocked: bool) -> bool {
        let previous = self.path.replace((wan, warp));
        if previous != self.path {
            // An old probe cannot report on a different address or tunnel.
            self.pending = None;
            return warp.is_some()
                || previous.is_some_and(|(_, tunnel)| tunnel.is_some())
                || blocked;
        }
        blocked
            && self
                .last
                .is_none_or(|last| now.duration_since(last) >= RETRY)
    }

    pub(super) fn poll(
        &mut self,
        now: Instant,
        wan: Uplink,
        warp: Option<Uplink>,
        gateway: &Mutex<Gateway>,
    ) {
        if wan.ip.is_unspecified() {
            *self = Self::default();
            return;
        }
        if self.path == Some((wan, warp))
            && let Some(job) = &self.pending
        {
            if !job.is_finished() {
                return;
            }
            if let Some(job) = self.pending.take()
                && let Ok(Some(blocked)) = job.join()
                && let Some(start) = self.last
            {
                gateway
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_egress_check(wan, start, blocked);
            }
        }
        let blocked = gateway
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .egress_blocked();
        if self.due(now, wan, warp, blocked) {
            self.last = Some(now);
            self.pending = thread::Builder::new().spawn(move || probe(wan)).ok();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_on_tunnel_changes_and_retry_only_while_blocked() {
        let wan = Uplink {
            index: 5,
            ip: Ipv4Addr::new(192, 0, 2, 1),
        };
        let warp = Some(Uplink {
            index: 7,
            ip: Ipv4Addr::new(192, 0, 2, 2),
        });
        let mut monitor = EthernetCheck::default();
        let start = Instant::now();
        assert!(!monitor.due(start, wan, None, false));
        assert!(monitor.due(start, wan, warp, false));
        monitor.last = Some(start);
        assert!(!monitor.due(start, wan, warp, true));
        assert!(monitor.due(start + RETRY, wan, warp, true));
        assert!(!monitor.due(start + RETRY, wan, warp, false));
        assert!(monitor.due(start + RETRY, wan, None, false));
        assert!(monitor.due(start + RETRY, wan, warp, false));
    }

    #[test]
    #[ignore = "Requires live Ethernet and WARP and contacts public TCP port 443"]
    fn live_ethernet_with_warp() {
        use super::super::adapter::{SourceKind, sources};
        let list = sources();
        assert!(list.iter().any(|s| s.kind == SourceKind::Warp));
        let source = list
            .iter()
            .find(|s| s.kind == SourceKind::Ethernet)
            .unwrap();
        let wan = Uplink {
            index: source.index,
            ip: source.ipv4,
        };
        let result = probe(wan);
        println!("Ethernet interface {} access denied: {result:?}", wan.index);
        assert!(result.is_some(), "inconclusive connectivity check");
    }

    #[test]
    fn only_consistent_denials_report_a_block() {
        let denied = || io::Error::from_raw_os_error(10013);
        assert_eq!(check(|_| Err(denied())), Some(true));
        let mut calls = 0;
        assert_eq!(
            check(|address| {
                assert_eq!(address.port(), 443);
                calls += 1;
                if calls == 1 { Err(denied()) } else { Ok(()) }
            }),
            Some(false)
        );
        assert_eq!(calls, 2);
        assert_eq!(check(|_| Err(io::ErrorKind::TimedOut.into())), None);
    }
}
