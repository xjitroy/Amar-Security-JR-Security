//! Local VPN userspace packet metadata engine and firewall rule model.
//! Never stores or inspects decrypted payloads or message content.

pub mod engine;
pub mod firewall;
pub mod packet;
pub mod socks5;
pub mod tcp_relay;

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::net::SocketAddr;
use thiserror::Error;

/// How inspected flows leave the device (unified Security Engine):
/// `Direct` = Network Monitoring egress (traffic exits on the phone's
/// own connection, IP unchanged); `Socks5` = Global VPN egress (relay
/// sockets connect through the local SOCKS5 proxy served by the active
/// tunnel's netstack, so traffic exits encrypted via the selected
/// country server). Inspection (flows, DNS correlation, GeoIP inputs,
/// firewall) runs identically before either egress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EgressConfig {
    #[default]
    Direct,
    Socks5(SocketAddr),
}

impl EgressConfig {
    pub fn is_tunnel(&self) -> bool {
        matches!(self, EgressConfig::Socks5(_))
    }
}

pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Error)]
pub enum NetError {
    #[error("invalid packet: {0}")]
    InvalidPacket(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Other,
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
            Protocol::Icmp => "ICMP",
            Protocol::Other => "OTHER",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AttributionConfidence {
    ExactUid,
    SharedUid,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FirewallAction {
    MonitorOnly,
    Allow,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowMetadata {
    pub uid: Option<i32>,
    pub attribution: AttributionConfidence,
    pub protocol: Protocol,
    pub dst_ip: String,
    pub dst_port: u16,
    pub hostname: Option<String>,
    pub hostname_evidence: Option<String>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub first_seen_ms: i64,
    #[serde(default)]
    pub last_active_ms: i64,
    pub last_seen_ms: i64,
    /// Destination matched the threat policy (feed/offline indicators).
    #[serde(default)]
    pub threat_match: bool,
    /// The firewall blocked this destination (enforce mode / user block).
    #[serde(default)]
    pub blocked: bool,
    /// Blocked by the flagged-country rule: awaiting the user's
    /// Allow once / Always allow / Keep blocked decision.
    #[serde(default)]
    pub flagged_blocked: bool,
    /// True when this flow egressed through the VPN tunnel.
    #[serde(default)]
    pub via_tunnel: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRule {
    pub id: String,
    pub uid: Option<i32>,
    pub endpoint: Option<String>,
    pub action: FirewallAction,
    pub temporary_until_ms: Option<i64>,
}

/// Bounded in-memory flow metadata ring buffer.
pub struct BoundedFlowLog {
    capacity: usize,
    entries: VecDeque<FlowMetadata>,
}

impl BoundedFlowLog {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: VecDeque::new(),
        }
    }

    pub fn push(&mut self, item: FlowMetadata) {
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(item);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn snapshot(&self) -> Vec<FlowMetadata> {
        self.entries.iter().cloned().collect()
    }

    /// Return all entries and clear the log.
    pub fn drain(&mut self) -> Vec<FlowMetadata> {
        self.entries.drain(..).collect()
    }
}

pub fn crate_version() -> &'static str {
    CRATE_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_log_is_bounded() {
        let mut log = BoundedFlowLog::new(2);
        for i in 0..5 {
            log.push(FlowMetadata {
                uid: Some(1000 + i),
                attribution: AttributionConfidence::ExactUid,
                protocol: Protocol::Tcp,
                dst_ip: "93.184.216.34".to_string(),
                dst_port: 443,
                hostname: None,
                hostname_evidence: None,
                tx_bytes: 120,
                rx_bytes: 400,
                first_seen_ms: i as i64,
                last_active_ms: i as i64,
                last_seen_ms: i as i64,
                threat_match: false,
                blocked: false,
                flagged_blocked: false,
                via_tunnel: false,
            });
        }
        assert_eq!(log.len(), 2);
        assert_eq!(log.snapshot()[0].uid, Some(1003));
    }
}
