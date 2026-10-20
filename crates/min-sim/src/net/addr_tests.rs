// SPDX-License-Identifier: Apache-2.0
use super::*;

/// Every node is a host of its own, so no per-host budget of a node is
/// shared by the crowd, and its address still names it.
#[test]
fn each_node_is_its_own_host_and_its_address_names_it() {
    let ids = [NodeId(0), NodeId(1), NodeId(255), NodeId(256)];
    for (i, a) in ids.iter().enumerate() {
        for kind in InterfaceKind::ALL {
            let addr = synth_addr_on(kind, *a);
            assert_eq!(id_of_addr(addr), Some(*a), "{kind:?}");
            // TASK-435: the node reads the edge's interface off the variant.
            assert_eq!(InterfaceKind::of(&addr), kind);
        }
        for b in &ids[i + 1..] {
            assert_ne!(synth_addr(*a).ip(), synth_addr(*b).ip());
        }
    }
}
