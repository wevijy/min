// SPDX-License-Identifier: Apache-2.0
use super::*;

/// Every node is a host of its own, so no per-host budget of a node is
/// shared by the crowd, and its address still names it.
#[test]
fn each_node_is_its_own_host_and_its_address_names_it() {
    let ids = [NodeId(0), NodeId(1), NodeId(255), NodeId(256)];
    for (i, a) in ids.iter().enumerate() {
        assert_eq!(id_of_addr(synth_addr_transport(*a)), Some(*a));
        for b in &ids[i + 1..] {
            assert_ne!(synth_addr(*a).ip(), synth_addr(*b).ip());
        }
    }
}
