//! guard-core: the small trusted part of guard. Plain Rust, no aio-rs.
//!
//! Pure policy, box argument building, secret paths, the network gate, the
//! in-box relay, project diffs, the record hash chain, and the box attack
//! suite.

pub mod agent;
pub mod approval;
pub mod attacks;
pub mod boxargs;
pub mod canary;
pub mod command;
pub mod diff;
pub mod mcp;
pub mod phone;
pub mod policy;
pub mod proxy;
pub mod record;
pub mod relay;
pub mod run;
pub mod secret_paths;
pub mod secret_scan;
pub mod secrets;
pub mod snapshot;
pub mod taint;
pub mod util;
