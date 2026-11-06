//! Unit and loopback integration tests. The fake agent binds 127.0.0.1:0
//! only; no test contacts a real host.

mod agent;
mod ber_tests;
mod client_tests;
mod fixtures;
mod mib_tests;
mod notify_tests;
mod usm_tests;
