//! Types shared by every scan engine.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::service::ServiceInfo;
use crate::targets::Target;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PortState {
    #[serde(rename = "open")]
    Open,
    #[serde(rename = "closed")]
    Closed,
    #[serde(rename = "filtered")]
    Filtered,
    #[serde(rename = "unfiltered")]
    Unfiltered,
    #[serde(rename = "open|filtered")]
    OpenFiltered,
}

impl PortState {
    pub const ALL: [PortState; 5] = [
        PortState::Open,
        PortState::Closed,
        PortState::Filtered,
        PortState::Unfiltered,
        PortState::OpenFiltered,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            PortState::Open => "open",
            PortState::Closed => "closed",
            PortState::Filtered => "filtered",
            PortState::Unfiltered => "unfiltered",
            PortState::OpenFiltered => "open|filtered",
        }
    }

    pub(crate) fn code(self) -> u8 {
        self as u8 + 1
    }

    pub(crate) fn from_code(c: u8) -> Option<Self> {
        Self::ALL.get(usize::from(c).checked_sub(1)?).copied()
    }

    /// States worth listing even in big scans.
    pub fn interesting(self) -> bool {
        matches!(
            self,
            PortState::Open | PortState::Unfiltered | PortState::OpenFiltered
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    NoResponse,
    SynAck,
    Reset,
    UdpResponse,
    PortUnreach,
    HostUnreach,
    NetUnreach,
    ProtoUnreach,
    AdminProhibited,
    ConnRefused,
    EchoReply,
    TcpResponse,
    UserSet,
}

impl Reason {
    const ALL: [Reason; 13] = [
        Reason::NoResponse,
        Reason::SynAck,
        Reason::Reset,
        Reason::UdpResponse,
        Reason::PortUnreach,
        Reason::HostUnreach,
        Reason::NetUnreach,
        Reason::ProtoUnreach,
        Reason::AdminProhibited,
        Reason::ConnRefused,
        Reason::EchoReply,
        Reason::TcpResponse,
        Reason::UserSet,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Reason::NoResponse => "no-response",
            Reason::SynAck => "syn-ack",
            Reason::Reset => "reset",
            Reason::UdpResponse => "udp-response",
            Reason::PortUnreach => "port-unreach",
            Reason::HostUnreach => "host-unreach",
            Reason::NetUnreach => "net-unreach",
            Reason::ProtoUnreach => "proto-unreach",
            Reason::AdminProhibited => "admin-prohibited",
            Reason::ConnRefused => "conn-refused",
            Reason::EchoReply => "echo-reply",
            Reason::TcpResponse => "tcp-response",
            Reason::UserSet => "user-set",
        }
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn from_icmp_unreach(code: u8) -> Reason {
        match code {
            0 => Reason::NetUnreach,
            1 => Reason::HostUnreach,
            2 => Reason::ProtoUnreach,
            3 => Reason::PortUnreach,
            _ => Reason::AdminProhibited,
        }
    }
}

/// Packs a (state, reason) pair into one byte for lock-free result tables. 0 = no answer yet.
pub(crate) fn pack(state: PortState, reason: Reason) -> u8 {
    state.code() | ((reason as u8) << 4)
}

pub(crate) fn unpack(cell: u8) -> Option<(PortState, Reason)> {
    let state = PortState::from_code(cell & 0x0f)?;
    let reason = Reason::ALL
        .get(usize::from(cell >> 4))
        .copied()
        .unwrap_or(Reason::NoResponse);
    Some((state, reason))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

#[derive(Clone, Debug)]
pub struct PortHit {
    pub port: u16,
    pub proto: Proto,
    pub state: PortState,
    pub reason: Reason,
    pub ttl: Option<u8>,
    /// Boxed: one `PortHit` exists per scanned port, almost all without a service, and
    /// this keeps them at 16 bytes instead of ~110.
    pub service: Option<Box<ServiceInfo>>,
}

#[derive(Clone, Debug)]
pub struct HostScan {
    pub target: Target,
    pub up: bool,
    pub up_reason: Reason,
    pub rtt: Option<Duration>,
    pub ttl: Option<u8>,
    pub window: Option<u16>,
    /// Every scanned port, sorted by (proto, port).
    pub ports: Vec<PortHit>,
}

impl HostScan {
    pub fn new(target: Target) -> Self {
        HostScan {
            target,
            up: false,
            up_reason: Reason::NoResponse,
            rtt: None,
            ttl: None,
            window: None,
            ports: Vec::new(),
        }
    }

    pub fn merge_rtt(&mut self, rtt: Option<Duration>) {
        self.rtt = match (self.rtt, rtt) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
    }
}

/// Drop detection shared by the scan engines.
///
/// Hosts (macOS among them) rate-limit RST/ICMP replies, so a fast scan silently loses
/// answers and closed ports look filtered. If a *retransmission* pass still gets a
/// meaningful share of answers, the silence was loss, not filtering: slow down to the
/// rate at which answers actually arrived and keep going while that keeps paying off.
pub struct Adaptive {
    pub rate: u64,
    retries: u32,
    pub pass: u32,
}

impl Adaptive {
    const MAX_EXTRA_PASSES: u32 = 8;

    pub fn new(rate: u64, retries: u32) -> Self {
        Adaptive {
            rate,
            retries,
            pass: 0,
        }
    }

    /// Records a finished pass; returns true if another pass should run.
    pub fn after_pass(&mut self, sent: u64, gained: u64, elapsed: Duration) -> bool {
        let was_retry = self.pass >= 1;
        self.pass += 1;
        if std::env::var_os("TRANS_DEBUG").is_some() {
            eprintln!(
                "[debug] pass {}: sent {sent}, gained {gained}, {:.2}s, rate {}",
                self.pass,
                elapsed.as_secs_f64(),
                self.rate
            );
        }
        let drops = was_retry && gained >= 10 && gained * 100 >= sent;
        if drops {
            let observed = gained as f64 / elapsed.as_secs_f64().max(1e-3);
            let r = (observed * 1.5).max(50.0) as u64;
            let new = if self.rate == 0 { r } else { self.rate.min(r) };
            if new != self.rate {
                eprintln!(
                    "\r\x1b[Knote: target is rate-limiting replies ({gained}/{sent} answers on retry), slowing to {new}/s"
                );
            }
            self.rate = new;
        }
        if self.pass <= self.retries {
            return true;
        }
        drops && self.pass <= self.retries + Self::MAX_EXTRA_PASSES
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive() {
        // filtered host: retry gains nothing -> stop after configured retries
        let mut a = Adaptive::new(1000, 1);
        assert!(a.after_pass(100, 0, Duration::from_secs(1)));
        assert!(!a.after_pass(100, 0, Duration::from_secs(1)));
        // lossy host: retry still gains -> slow down and continue
        let mut a = Adaptive::new(0, 1);
        assert!(a.after_pass(3000, 400, Duration::from_secs(1)));
        assert!(a.after_pass(2600, 500, Duration::from_secs(2)));
        assert_eq!(a.rate, 375);
        assert!(!a.after_pass(2100, 10, Duration::from_secs(5)));
    }

    #[test]
    fn port_hit_stays_small() {
        assert!(
            std::mem::size_of::<PortHit>() <= 16,
            "PortHit grew: {} bytes",
            std::mem::size_of::<PortHit>()
        );
    }

    #[test]
    fn pack_roundtrip() {
        for s in PortState::ALL {
            for r in Reason::ALL {
                assert_eq!(unpack(pack(s, r)), Some((s, r)));
            }
        }
        assert_eq!(unpack(0), None);
    }
}
