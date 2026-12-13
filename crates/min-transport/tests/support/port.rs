// SPDX-License-Identifier: Apache-2.0
//! A loopback port for a test that lets it go and takes it again later
//! (TASK-412, TASK-725). One file, included with `#[path]` by every test
//! that needs it, so the workspace keeps one helper without a test crate.
//!
//! A `bind(0)` port comes from the kernel's ephemeral range: once the probe
//! lets it go, any `bind(0)` or outgoing `connect` of another test or process
//! may get it, and the test's own late bind fails with `AddrInUse` (or a
//! "dead" port suddenly answers). A port below `ip_local_port_range` is
//! taken only by an explicit bind.

#![allow(dead_code)]

/// Lowest port [`free_port`] picks: above the privileged range.
pub const FIXED_PORT_FLOOR: u16 = 1024;
/// Picks [`free_port`] tries before giving up.
const PORT_PICKS: usize = 64;

/// A loopback port that is free now and that the kernel hands to no one by
/// itself: random in `[FIXED_PORT_FLOOR, ephemeral_port_low())`, checked
/// free with a probe bind.
pub fn free_port() -> u16 {
    let ephemeral_low = ephemeral_port_low();
    (0..PORT_PICKS)
        .map(|_| rand::random_range(FIXED_PORT_FLOOR..ephemeral_low))
        .find(|port| std::net::TcpListener::bind(("127.0.0.1", *port)).is_ok())
        .expect("no free port below the ephemeral range")
}

/// [`free_port`] as a `127.0.0.1:port` string.
pub fn free_addr() -> String {
    format!("127.0.0.1:{}", free_port())
}

/// The low end of the kernel's ephemeral port range.
pub fn ephemeral_port_low() -> u16 {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .expect("ip_local_port_range")
        .split_whitespace()
        .next()
        .and_then(|low| low.parse().ok())
        .expect("ip_local_port_range low end")
}
