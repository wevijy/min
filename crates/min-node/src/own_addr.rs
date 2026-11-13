// SPDX-License-Identifier: Apache-2.0
//! TASK-597: the one place that answers "is this address ours, and as
//! what?" (`plans/unlinkable-addresses.md` §0.1 P5).
//!
//! Before it five sites compared a destination hash with the node's own
//! hashes, each in its own way, and one of them alone knew about hosted
//! channels. Every site now asks [`OwnDests`] and decides by the
//! [`OwnKind`] it gets; the rendezvous addresses a node listens on
//! (TASK-598) join here, not at the sites.

use min_identity::{Destination, ADDRESS_LEN};

/// What an address of this node is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnKind {
    /// The LXMF delivery address.
    Delivery,
    /// The propagation-node address, when the node runs one.
    Propagation,
    /// A channel this node hosts.
    Channel,
}

/// The addresses this node answers for under its own identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnDests {
    /// The LXMF delivery address.
    pub delivery: [u8; ADDRESS_LEN],
    /// The propagation-node address, when the node runs one.
    pub propagation: Option<[u8; ADDRESS_LEN]>,
}

impl OwnDests {
    /// The own addresses behind the node's two destinations.
    pub fn of(delivery: &Destination, propagation: Option<&Destination>) -> Self {
        Self {
            delivery: delivery.hash,
            propagation: propagation.map(|d| d.hash),
        }
    }

    /// What `dest` is to this node, hosted channels aside; `None` when it
    /// is not ours.
    pub fn kind(&self, dest: &[u8; ADDRESS_LEN]) -> Option<OwnKind> {
        if *dest == self.delivery {
            Some(OwnKind::Delivery)
        } else if self.propagation == Some(*dest) {
            Some(OwnKind::Propagation)
        } else {
            None
        }
    }

    /// [`OwnDests::kind`] for a site that also serves hosted channels:
    /// `hosts` says whether `dest` is one. The own destinations win, so
    /// `hosts` is not asked for them.
    pub fn kind_with_channels(
        &self,
        dest: &[u8; ADDRESS_LEN],
        hosts: impl FnOnce(&[u8; ADDRESS_LEN]) -> bool,
    ) -> Option<OwnKind> {
        self.kind(dest)
            .or_else(|| hosts(dest).then_some(OwnKind::Channel))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DELIVERY: [u8; ADDRESS_LEN] = [0x01; ADDRESS_LEN];
    const PROPAGATION: [u8; ADDRESS_LEN] = [0x02; ADDRESS_LEN];
    const CHANNEL: [u8; ADDRESS_LEN] = [0x03; ADDRESS_LEN];
    const FOREIGN: [u8; ADDRESS_LEN] = [0x04; ADDRESS_LEN];

    /// TASK-597 AC#1. One question names the kind of every own address and
    /// refuses a foreign one; the five sites that used to compare hashes
    /// themselves hold no such comparison any more.
    #[test]
    fn own_address_kind_is_asked_in_one_place() {
        let own = OwnDests {
            delivery: DELIVERY,
            propagation: Some(PROPAGATION),
        };
        let hosts = |d: &[u8; ADDRESS_LEN]| *d == CHANNEL;
        assert_eq!(own.kind(&DELIVERY), Some(OwnKind::Delivery));
        assert_eq!(own.kind(&PROPAGATION), Some(OwnKind::Propagation));
        assert_eq!(own.kind(&CHANNEL), None, "channels need the host's word");
        assert_eq!(own.kind(&FOREIGN), None);
        assert_eq!(
            own.kind_with_channels(&CHANNEL, hosts),
            Some(OwnKind::Channel)
        );
        assert_eq!(
            own.kind_with_channels(&DELIVERY, |_| panic!("not asked")),
            Some(OwnKind::Delivery)
        );
        assert_eq!(own.kind_with_channels(&FOREIGN, hosts), None);

        let no_node = OwnDests {
            delivery: DELIVERY,
            propagation: None,
        };
        assert_eq!(no_node.kind(&PROPAGATION), None);

        // The sites ask here: none compares a hash with our own itself.
        for (file, src) in [
            ("node/recv.rs", include_str!("node/recv.rs")),
            ("node/recv_link.rs", include_str!("node/recv_link.rs")),
            (
                "handlers/link_request.rs",
                include_str!("handlers/link_request.rs"),
            ),
            ("handlers/data.rs", include_str!("handlers/data.rs")),
        ] {
            assert!(src.contains("OwnDests"), "{file} does not ask OwnDests");
            for stale in [
                "== my_lxmf_dest.hash",
                "== my_lxmf_dest_hash",
                "== my_delivery",
                "d.hash == lr.destination_hash",
                "pr.target_hash == d.hash",
            ] {
                assert!(!src.contains(stale), "{file} still compares: {stale}");
            }
        }
    }
}
