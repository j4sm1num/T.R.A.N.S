//! Raw-packet scans on platforms without BPF/raw TCP sockets (Windows).
//! Windows refuses to send TCP over raw sockets, so only the connect scan is available;
//! this module keeps the same API and reports a clear error.

use std::net::Ipv4Addr;
use std::time::Duration;

use crate::scan::{PortState, Reason};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Syn,
    Fin,
    Null,
    Xmas,
    Ack,
    Window,
    Maimon,
    Udp,
    Discover,
}

impl Mode {
    pub fn silent_state(self) -> PortState {
        match self {
            Mode::Fin | Mode::Null | Mode::Xmas | Mode::Maimon | Mode::Udp => {
                PortState::OpenFiltered
            }
            _ => PortState::Filtered,
        }
    }
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug)]
pub enum Probe {
    Port(u16),
}

impl Probe {
    pub fn ports(_mode: Mode, ports: &[u16]) -> Vec<Probe> {
        ports.iter().map(|&p| Probe::Port(p)).collect()
    }
}

#[allow(dead_code)]
pub struct RawOpts {
    pub rate: u64,
    pub timeout: Duration,
    pub retries: u32,
    pub sport: Option<u16>,
    pub ttl: Option<u8>,
    pub iface: Option<String>,
    pub randomize: bool,
    pub progress: bool,
}

pub struct RawOutcome {
    pub rtt: Vec<Option<Duration>>,
    pub ttl: Vec<Option<u8>>,
    pub window: Vec<Option<u16>>,
    pub send_failures: usize,
}

impl RawOutcome {
    pub fn get(&self, _host: usize, _probe: usize) -> Option<(PortState, Reason, u8)> {
        None
    }

    pub fn host_answered(&self, _host: usize) -> bool {
        false
    }
}

pub fn is_root() -> bool {
    false
}

pub fn discovery_probes(_methods: &str) -> Vec<Probe> {
    Vec::new()
}

pub fn run(
    _mode: Mode,
    _hosts: &[Ipv4Addr],
    _probes: &[Probe],
    _opts: &RawOpts,
) -> Result<RawOutcome, String> {
    Err("raw-packet scans are not supported on this platform, use -sT".into())
}
