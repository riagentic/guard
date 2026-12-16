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
#[cfg(target_os = "macos")]
pub mod macbox;
pub mod mcp;
pub mod phone;
pub mod policy;
pub mod proxy;
pub mod record;
#[cfg(target_os = "linux")]
pub mod relay;
#[cfg(not(target_os = "linux"))]
pub mod relay {
    /// The in-box relay (seccomp exec gate + loopback forwarder) is Linux-only.
    pub fn run(_args: &[String]) -> i32 {
        eprintln!("guard: the relay helper is only available on Linux");
        2
    }
}
pub mod run;
pub mod secret_paths;
pub mod secret_scan;
pub mod secrets;
pub mod snapshot;
pub mod taint;
pub mod util;
