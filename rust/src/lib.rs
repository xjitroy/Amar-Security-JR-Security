#![deny(unsafe_op_in_unsafe_fn)]
pub mod policy;
pub mod audit;
#[cfg(target_os = "android")]
mod android;

pub mod classification;

pub mod appops;

pub mod profiles;

pub mod snapshots;

pub mod firewall;

pub mod network;

pub mod power_history;

pub mod notification;

pub mod automation;

pub mod lifecycle;

pub mod netpolicy;

pub mod special_access;

pub mod endpoint;

pub mod battery_evidence;

pub mod indicators;

pub mod dns_metadata;

pub mod standby;

pub mod geoip;

pub mod udp_forward;

pub mod tcp_wire;

pub mod tcp_flow;

pub mod tcp_relay;

pub mod tcp_bridge;

pub mod behavior;

pub mod free_space;

pub mod flow_metadata;
