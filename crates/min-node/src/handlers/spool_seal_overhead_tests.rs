// SPDX-License-Identifier: Apache-2.0
use super::SPOOL_SEAL_OVERHEAD;
use min_identity::{PrivateIdentity, ADDRESS_LEN};

/// The flood guard weighs a row by its payload plus
/// [`SPOOL_SEAL_OVERHEAD`]: the constant is what sealing a typical row
/// actually adds — a DM with one attachment, the shape the measurement
/// was taken on — so the byte budget holds on disk.
#[test]
fn the_seal_overhead_is_what_a_sealed_row_costs() {
    let me = PrivateIdentity::generate();
    let name = "big0.bin".to_string();
    let data = vec![0x42; 512 * 1024];
    let content = b"vlozhenie".to_vec();
    let attachment = data.len();
    let rec = crate::spool::SpoolRecord {
        source_hash: [0x5A; ADDRESS_LEN],
        title: None,
        content,
        received_at: 1_700_000_000_000,
        ttl_secs: None,
        reply_to: None,
        reply_quote: None,
        lxmf_timestamp: 1_700_000_000.0,
        image: None,
        file: Some((name, data)),
        msg_hash: Some([0x77; min_identity::TRUNCATED_HASH_LEN]),
        file_ref: None,
        voice: false,
        attachments_dropped: 0,
    };
    let sealed = crate::spool::seal_to_self(&me, &rec).unwrap();
    // The frame of the doc comment: the sealed row less the attachment
    // alone (the rest of the payload is counted in by the guard too, so
    // the constant errs on the safe side by those few bytes).
    assert_eq!(sealed.len() - attachment, SPOOL_SEAL_OVERHEAD);
}
