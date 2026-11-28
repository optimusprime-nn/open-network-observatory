//! Per-host identification for Open Network Observatory.
//!
//! Every network function here is a *blocking* call with an explicit timeout,
//! intended to run inside discovery's worker pool. Each one has an `_at`
//! variant taking an explicit [`std::net::SocketAddr`] so tests (and callers
//! with non-standard ports) can aim it at a loopback responder.
//!
//! Parsers are pure functions over byte slices, independent of sockets, use
//! checked offsets and bounded allocation, and never panic on untrusted
//! input (each one is exercised by deterministic mutation fuzzing in tests).
//!
//! | Module | What it does |
//! |---|---|
//! | [`oui`] | MAC vendor lookup: built-in subset + IEEE MA-L/MA-M/MA-S CSV |
//! | [`netbios`] | NetBIOS node status (RFC 1002 4.2.17/4.2.18), UDP 137 |
//! | [`dns`] | DNS message codec (RFC 1035 4.1) with name compression |
//! | [`mdns`] | mDNS / DNS-SD queries (RFC 6762, RFC 6763) |
//! | [`ssdp`] | SSDP M-SEARCH and UPnP device description fetch |
//! | [`http`] | Minimal HTTP/1.1 GET: `<title>`, `Server`, auth realm |
//! | [`ssh`] | SSH identification string (RFC 4253 4.2) |
//! | [`ntp`] | NTP client query (RFC 5905), UDP 123: stratum and reference clock |
//! | [`classify`] | Rule-based device kind / model / OS guess from all evidence |
//!
//! TLS is deliberately not implemented (no certificate subject extraction):
//! a hand-written ClientHello parser was judged not worth its risk here.

pub mod classify;
pub mod dns;
pub mod http;
pub mod mdns;
mod net;
pub mod netbios;
pub mod ntp;
pub mod oui;
pub mod ssdp;
pub mod ssh;

#[cfg(test)]
mod fuzz;

pub use classify::{Evidence, Guess, guess};
pub use http::{HttpInfo, http_title, http_title_at};
pub use mdns::{MdnsHost, mdns_browse, mdns_browse_at, mdns_query_host, mdns_query_host_at};
pub use netbios::{NetbiosInfo, NetbiosName, netbios_names, netbios_names_at};
pub use ntp::{NtpInfo, ntp_query, ntp_query_at};
pub use oui::{Oui, OuiMatch, normalize_org};
pub use ssdp::{DeviceDescription, SsdpResponse, fetch_description, ssdp_search, ssdp_search_at};
pub use ssh::{SshBanner, ssh_banner, ssh_banner_at};
