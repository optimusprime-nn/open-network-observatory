//! Benchmarks for Open Network Observatory: decoder throughput, the loopback
//! collector -> store pipeline, inventory queries and the UDP receive
//! buffer. Everything is synthetic and loopback only; see docs/BENCHMARKS.md
//! for what the numbers do and do not show.

pub mod decode;
pub mod inventory;
pub mod pipeline;
pub mod rcvbuf;
pub mod report;
pub mod sender;
pub mod synth;
pub mod sys;
