//! SNMP integration point for discovery. Filled in once `ono-snmp` lands.

use crate::config::Snmp;
use ono_core::inventory::{InterfaceFacts, SnmpFacts};
use std::net::IpAddr;

pub fn probe(_ip: IpAddr, _cfg: &Snmp) -> Option<SnmpFacts> {
    None
}

pub fn poll_interfaces(_ip: IpAddr, _cfg: &Snmp) -> Option<Vec<InterfaceFacts>> {
    None
}
