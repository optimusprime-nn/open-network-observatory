//! Minimal SNMP v1/v2c/v3 client and MIB walkers for ONO discovery.
//!
//! * [`ber`] / [`pdu`]: strict BER codec and PDU/message encoding (std only).
//! * [`Client`]: blocking UDP client with Get/GetNext/GetBulk/walk and
//!   SNMPv3 USM (MD5/SHA-1/SHA-256 auth, DES/AES-128 privacy).
//! * [`mib`]: typed walkers (system, interfaces, addresses, ARP, LLDP, CDP,
//!   FDB) and a device-kind heuristic.
//! * [`probe`]: try a list of credentials against one host.
//! * [`notify`]: socket-independent trap/inform receiver (SNMPv1 Trap-PDU,
//!   SNMPv2c, SNMPv3 USM with engine discovery for informs).
//!
//! See the crate README for what has and has not been tested against real
//! devices.

pub mod ber;
mod client;
mod error;
pub mod mib;
pub mod notify;
pub mod pdu;
pub mod usm;

#[cfg(test)]
mod tests;

/// Loopback fake agent for downstream integration tests only (feature
/// `test-agent`; never enabled in release builds). Paths are relative to
/// `src/` because these are declared at the crate root.
#[cfg(feature = "test-agent")]
#[doc(hidden)]
#[allow(dead_code, clippy::all)]
#[path = "tests/agent.rs"]
pub mod test_agent;
/// Synthetic MIB fixtures for the fake agent (feature `test-agent`).
#[cfg(feature = "test-agent")]
#[doc(hidden)]
#[allow(dead_code, clippy::all)]
#[path = "tests/fixtures.rs"]
pub mod test_fixtures;

use std::net::SocketAddr;

pub use ber::{Oid, Value};
pub use client::{Client, ClientConfig, Credentials};
pub use error::{Error, ReportKind, Result, error_status_name};
pub use mib::SystemInfo;
pub use usm::{AuthProtocol, PrivProtocol};

/// Try each credential in order and return the first client whose agent
/// answers the system group with at least one object, together with that
/// system info. Credentials that are invalid locally (for example a short
/// SNMPv3 password) are skipped. Each attempt costs up to
/// `cfg.timeout * (cfg.retries + 1)`; a discovery sweep will usually pass a
/// short timeout and `retries: 0`.
pub fn probe(
    target: SocketAddr,
    credentials: &[Credentials],
    cfg: ClientConfig,
) -> Option<(Client, SystemInfo)> {
    credentials.iter().find_map(|cred| {
        let client = Client::new(target, cred.clone(), cfg).ok()?;
        let sys = mib::system(&client).ok()?;
        (!sys.is_empty()).then_some((client, sys))
    })
}
