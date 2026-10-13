// SPDX-License-Identifier: Apache-2.0
//! TASK-170 §5: a catch-up is meta, not an empty letter.
use super::*;
use min_identity::PrivateIdentity;
use min_lxmf::{CatchupMessage, GroupCatchup};

#[test]
fn a_catchup_carries_meta() {
    let catchup = GroupCatchup {
        group_id: vec![0xE1; 32],
        messages: vec![CatchupMessage {
            msg_ts_ms: 1,
            body: b"late".to_vec(),
        }],
    };
    let me = PrivateIdentity::generate();
    let wire =
        min_lxmf::build_group_catchup(&me, [0xD0; ADDRESS_LEN], 1.0, &catchup).expect("build");
    let parsed = min_lxmf::parse(&wire).expect("parse");
    assert!(carries_meta_payload(&parsed));
}
