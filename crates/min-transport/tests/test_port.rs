// SPDX-License-Identifier: Apache-2.0
//! TASK-725: the shared test-port helper hands out ports the kernel never
//! gives to a `bind(0)` or an outgoing `connect`.

#[path = "support/port.rs"]
mod port;

/// Picks checked: enough that a helper drawing from the ephemeral range
/// would land inside it at least once.
const PICKS: usize = 200;

#[test]
fn reserved_port_is_below_the_ephemeral_range() {
    let low = port::ephemeral_port_low();
    for _ in 0..PICKS {
        let p = port::free_port();
        assert!(
            (port::FIXED_PORT_FLOOR..low).contains(&p),
            "port {p} is outside [{}, {low})",
            port::FIXED_PORT_FLOOR
        );
    }
}
