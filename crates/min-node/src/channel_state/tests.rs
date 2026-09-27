// SPDX-License-Identifier: Apache-2.0
use super::*;

const NOW: u64 = 1_790_000_000;

fn seqs() -> LastSeq {
    HashMap::from([([1; ADDRESS_LEN], 7), ([2; ADDRESS_LEN], u64::MAX)])
}

#[test]
fn a_public_state_round_trips() {
    let (last_seq, membership) = decode(&encode(&seqs(), None)).unwrap();
    assert_eq!(last_seq, seqs());
    assert!(membership.is_none());
}

#[test]
fn a_private_state_round_trips() {
    let membership = Membership::new(NOW);
    let (last_seq, restored) = decode(&encode(&seqs(), Some(&membership))).unwrap();
    assert_eq!(last_seq, seqs());
    assert_eq!(restored.unwrap().keys(), membership.keys());
}

#[test]
fn a_corrupt_state_is_refused_without_a_panic() {
    for good in [
        encode(&seqs(), None),
        encode(&seqs(), Some(&Membership::new(NOW))),
    ] {
        for len in 0..good.len() {
            assert!(decode(&good[..len]).is_none(), "cut at {len}");
        }
        let mut longer = good.to_vec();
        longer.push(0);
        assert!(decode(&longer).is_none(), "trailing byte");
        let mut magic = good.to_vec();
        magic[3] = b'2';
        assert!(decode(&magic).is_none(), "magic");
    }
    let mut flag = encode(&LastSeq::new(), None).to_vec();
    *flag.last_mut().unwrap() = 2;
    assert!(decode(&flag).is_none(), "flag");
}
