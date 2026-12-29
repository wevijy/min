// SPDX-License-Identifier: Apache-2.0
use super::*;

/// TASK-303 STORE1-5, the outbox sites: a row that does not decrypt
/// is skipped by the history and by the send queue. In the queue it sat
/// at the head (oldest `next_attempt_at_ms`) and failed every claim, so
/// nothing behind it was ever sent.
#[test]
fn an_unreadable_outbox_row_blocks_neither_history_nor_sending() {
    let path = std::env::temp_dir().join(format!(
        "min-store-t303-outbox-{}-{:?}.db",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_file(&path);
    let mut store = Store::open(&path, Some([0x5D; 32])).unwrap();
    let bad = store
        .outbox_insert([0x11; ADDRESS_LEN], b"bad", 1000)
        .unwrap();
    store
        .outbox_insert([0x22; ADDRESS_LEN], b"good", 1001)
        .unwrap();
    store
        .conn
        .execute("UPDATE outbox SET payload = x'00' WHERE id = ?1", [bad])
        .unwrap();

    assert_eq!(store.outbox_list_pending(2000, 10).unwrap().len(), 1);
    let due = store.outbox_claim_due(2000, 10).unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].payload, b"good");
    drop(store);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn insert_and_get() {
    let store = Store::open_in_memory().unwrap();
    let id = store
        .outbox_insert([0x11; ADDRESS_LEN], b"hello", 1000)
        .unwrap();
    assert_eq!(id, 1);
    let e = store.outbox_get(id).unwrap().unwrap();
    assert_eq!(e.dest_hash, [0x11; ADDRESS_LEN]);
    assert_eq!(e.payload, b"hello");
    assert_eq!(e.status, Status::Pending);
    assert_eq!(e.attempts, 0);
    assert_eq!(e.next_attempt_at_ms, 1000);
}

/// MSGR-DELIVERY: the core of background resend — the retry frame is stored and read
/// while the device DEK is LOCKED. This is what distinguishes it from `payload`, which
/// is sealed and unavailable with a locked Store (`Err(Locked)`).
/// TASK-303 STORE1-9: a frame without its flags, or flags no `u8`
/// holds, is a damaged row. It used to read as "no frame" (or as the
/// low byte of the flags), and the caller could not tell.
#[test]
fn a_retry_frame_without_valid_flags_is_a_corrupt_row() {
    let store = Store::open_in_memory().unwrap();
    let id = store.outbox_insert([1; ADDRESS_LEN], b"x", 1000).unwrap();
    store
        .outbox_set_retry_frame(id, b"ct", 2, &[0xAB; 16])
        .unwrap();
    for flags in ["NULL", "300"] {
        store
            .conn
            .execute(
                &format!("UPDATE outbox SET retry_flags = {flags} WHERE id = ?1"),
                [id],
            )
            .unwrap();
        let read = store.outbox_retry_frame(id);
        assert!(
            matches!(read, Err(crate::StoreError::CorruptRow { .. })),
            "flags {flags}: {read:?}"
        );
    }
}

#[test]
fn retry_frame_roundtrips_while_store_locked() {
    let mut store = Store::open_in_memory().unwrap();
    store.unlock([7u8; 32]);
    let id = store
        .outbox_insert([1; ADDRESS_LEN], b"plain payload", 1000)
        .unwrap();
    store
        .outbox_set_retry_frame(id, b"mls-ciphertext", 0b0000_0010, &[0xAB; 16])
        .unwrap();

    store.lock();
    assert!(store.is_locked());
    // The sealed path really is closed when locked — a check that the test
    // verifies a real property, not a coincidence.
    assert!(matches!(
        store.outbox_get(id),
        Err(crate::StoreError::Locked)
    ));
    // …and the retry path works.
    let (frame, flags) = store.outbox_retry_frame(id).unwrap().unwrap();
    assert_eq!(frame, b"mls-ciphertext");
    assert_eq!(flags, 0b0000_0010);
    let (found, _) = store
        .outbox_by_msg_hash(&[0xAB; 16], &[1; ADDRESS_LEN])
        .unwrap()
        .unwrap();
    assert_eq!(found, id);
}

#[test]
fn unacked_rows_surface_only_after_ack_deadline() {
    let store = Store::open_in_memory().unwrap();
    let id = store.outbox_insert([1; ADDRESS_LEN], b"hi", 1000).unwrap();
    store.outbox_promote_to_in_flight_until(id, 31_000).unwrap();

    assert!(
        store.outbox_due_unacked(30_999, 10).unwrap().is_empty(),
        "before the deadline a row is not considered lost"
    );
    let due = store.outbox_due_unacked(31_000, 10).unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].id, id);
    assert_eq!(due[0].attempts, 1);
    assert_eq!(due[0].created_at_ms, 1000);
    assert!(!due[0].has_retry_frame, "the frame was not saved");

    // Delivery acknowledgement removes the row from the query.
    store.outbox_mark_delivered(id, ProofKind::Lxmf).unwrap();
    assert!(store.outbox_due_unacked(99_999, 10).unwrap().is_empty());
}

/// TASK-350: a send restarts the ACK window of an `in_flight` row, even one
/// an announce redrove to 'now', and is not counted as a retry.
#[test]
fn a_send_restarts_the_ack_window_of_a_redriven_row() {
    let store = Store::open_in_memory().unwrap();
    let id = store.outbox_insert([1; ADDRESS_LEN], b"hi", 1000).unwrap();
    store.outbox_promote_to_in_flight_until(id, 31_000).unwrap();
    store
        .outbox_redrive_unacked([1; ADDRESS_LEN], 2000)
        .unwrap();
    assert_eq!(store.outbox_due_unacked(2000, 10).unwrap().len(), 1);

    assert!(store.outbox_restart_ack_window(id, 32_000).unwrap());
    assert!(
        store.outbox_due_unacked(31_999, 10).unwrap().is_empty(),
        "the window runs from the send"
    );
    let due = store.outbox_due_unacked(32_000, 10).unwrap();
    assert_eq!(due[0].attempts, 1, "the send is not a retry");

    let pending = store.outbox_insert([2; ADDRESS_LEN], b"yo", 1000).unwrap();
    assert!(
        !store.outbox_restart_ack_window(pending, 32_000).unwrap(),
        "a pending row has no window to restart"
    );
}

/// A duplicate delivery-ACK must neither change the status a second time, nor
/// roll it back: `outbox_mark_delivered` suppresses the repeat with its own
/// `WHERE status IN (...)`. The SIM-FIND-4 bug class (idempotency of duplicates).
#[test]
fn duplicate_delivery_ack_is_idempotent() {
    let store = Store::open_in_memory().unwrap();
    let id = store.outbox_insert([1; ADDRESS_LEN], b"hi", 1000).unwrap();
    store.outbox_promote_to_in_flight_until(id, 31_000).unwrap();

    store.outbox_mark_delivered(id, ProofKind::Lxmf).unwrap();
    let after_first = store.outbox_get(id).unwrap().unwrap();
    store.outbox_mark_delivered(id, ProofKind::Lxmf).unwrap();
    let after_second = store.outbox_get(id).unwrap().unwrap();

    assert_eq!(after_first.status, Status::DeliveredLxmf);
    assert_eq!(after_second.status, Status::DeliveredLxmf);
    assert_eq!(after_second.attempts, after_first.attempts);
}

/// `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF`: 'accepted by the node' is its own
/// branch, not a step towards delivery. It also checks what must NOT be done:
/// downgrading an already-delivered row by the node's verdict.
#[test]
fn stored_on_node_is_its_own_branch_and_never_touches_delivered() {
    let store = Store::open_in_memory().unwrap();

    let uploaded = store.outbox_insert([1; ADDRESS_LEN], b"hi", 1000).unwrap();
    store
        .outbox_promote_to_in_flight_until(uploaded, 31_000)
        .unwrap();
    assert!(store.outbox_mark_stored_on_node(uploaded).unwrap());
    assert_eq!(
        store.outbox_get(uploaded).unwrap().unwrap().status,
        Status::StoredOnNode
    );
    // A repeated verdict (the node's retransmit) changes nothing.
    assert!(!store.outbox_mark_stored_on_node(uploaded).unwrap());

    // And the other way round: a row delivered by the direct path is not
    // downgraded by the node's verdict — otherwise a cross scene would erase the real ACK.
    let delivered = store.outbox_insert([2; ADDRESS_LEN], b"yo", 1000).unwrap();
    store
        .outbox_promote_to_in_flight_until(delivered, 31_000)
        .unwrap();
    store
        .outbox_mark_delivered(delivered, ProofKind::Lxmf)
        .unwrap();
    assert!(!store.outbox_mark_stored_on_node(delivered).unwrap());
    assert_eq!(
        store.outbox_get(delivered).unwrap().unwrap().status,
        Status::DeliveredLxmf
    );

    // A row on the node does NOT revive automatically on restart: `resurrect`
    // takes only `in_flight`, otherwise the accepted one would be uploaded again.
    assert_eq!(store.outbox_resurrect_in_flight(2000).unwrap(), 0);
    assert_eq!(
        store.outbox_get(uploaded).unwrap().unwrap().status,
        Status::StoredOnNode
    );
    // A manual retry by button is allowed: the envelope was not handed to the recipient.
    assert!(store
        .outbox_revive_for_resend("no-such-send-id", 3000)
        .unwrap()
        .is_none());
}

/// `ACK-MATCHES-ROW-WITHOUT-CHECKING-SENDER`: a delivery ACK is recognised by the
/// `msg_hash` of the signed body, but it has the right to close only the row of
/// ITS OWN recipient. Without a predicate on `dest_hash`, an acknowledgement from peer B
/// would close a queue row to peer A — and the same non-adversarial case is caught by
/// `LIMIT 1` when two rows share the same hash.
#[test]
fn msg_hash_lookup_is_scoped_to_dest() {
    let store = Store::open_in_memory().unwrap();
    let mine = store
        .outbox_insert([1; ADDRESS_LEN], b"to peer A", 1000)
        .unwrap();
    store
        .outbox_set_retry_frame(mine, b"ct", 2, &[0xAB; 16])
        .unwrap();
    // Its own ACK finds the row — a positive control that the predicate is not
    // just 'always None'.
    let (found, _) = store
        .outbox_by_msg_hash(&[0xAB; 16], &[1; ADDRESS_LEN])
        .unwrap()
        .unwrap();
    assert_eq!(found, mine);
    assert!(
        store
            .outbox_by_msg_hash(&[0xAB; 16], &[2; ADDRESS_LEN])
            .unwrap()
            .is_none(),
        "a row to peer A was found by confirmation from peer B"
    );
}

/// Rotation of a secure session (A-S4c2): the old ciphertext will not open under the
/// new session, so frames to this peer are reset, and to others — not.
#[test]
fn clear_retry_frames_is_scoped_to_dest() {
    let store = Store::open_in_memory().unwrap();
    let mine = store.outbox_insert([1; ADDRESS_LEN], b"a", 1000).unwrap();
    let other = store.outbox_insert([2; ADDRESS_LEN], b"b", 1000).unwrap();
    store
        .outbox_set_retry_frame(mine, b"frame-a", 2, &[0xA1; 16])
        .unwrap();
    store
        .outbox_set_retry_frame(other, b"frame-b", 2, &[0xB2; 16])
        .unwrap();

    assert_eq!(
        store.outbox_clear_retry_frames([1; ADDRESS_LEN]).unwrap(),
        1
    );
    assert!(store.outbox_retry_frame(mine).unwrap().is_none());
    assert!(store.outbox_retry_frame(other).unwrap().is_some());
    // msg_hash survives the reset — an ACK for a frame that already went out still
    // finds the row (the message could have arrived right before the rotate).
    let (found, _) = store
        .outbox_by_msg_hash(&[0xA1; 16], &[1; ADDRESS_LEN])
        .unwrap()
        .unwrap();
    assert_eq!(found, mine);
}

/// An application restart must not hand out rows of the secure queue to the
/// opportunistic replay: they have an empty `payload`, and it would honestly but fatally
/// mark them `dead`. This is how 'in transit' turned into 'not delivered'
/// on the very first restart.
#[test]
fn resurrect_skips_delivery_queue_rows() {
    let store = Store::open_in_memory().unwrap();
    let queued = store.outbox_insert([1; ADDRESS_LEN], b"", 1000).unwrap();
    let plain = store
        .outbox_insert([2; ADDRESS_LEN], b"wire", 1000)
        .unwrap();
    store
        .outbox_set_retry_frame(queued, b"ct", 2, &[0xC3; 16])
        .unwrap();
    store
        .outbox_promote_to_in_flight_until(queued, 5000)
        .unwrap();
    store
        .outbox_promote_to_in_flight_until(plain, 5000)
        .unwrap();

    assert_eq!(store.outbox_resurrect_in_flight(9_000).unwrap(), 1);
    assert_eq!(
        store.outbox_get(queued).unwrap().unwrap().status,
        Status::InFlight,
        "the queue row stays for the delivery tick",
    );
    assert_eq!(
        store.outbox_get(plain).unwrap().unwrap().status,
        Status::Pending,
        "a normal row still resurrects",
    );
}

/// The peer is back ⇒ its rows are ready immediately, but the attempt counter does not
/// grow (otherwise every announce would inflate the backoff), and other peers' rows
/// are not touched.
#[test]
fn redrive_pulls_only_target_peer_without_bumping_attempts() {
    let store = Store::open_in_memory().unwrap();
    let mine = store.outbox_insert([1; ADDRESS_LEN], b"a", 1000).unwrap();
    let other = store.outbox_insert([2; ADDRESS_LEN], b"b", 1000).unwrap();
    // `has_unacked` counts only rows of the secure queue (with `msg_hash`) —
    // ordinary outbox rows belong to the opportunistic path.
    store
        .outbox_set_retry_frame(mine, b"ct", 2, &[0xD4; 16])
        .unwrap();
    store
        .outbox_promote_to_in_flight_until(mine, 3_600_000)
        .unwrap();
    store
        .outbox_promote_to_in_flight_until(other, 3_600_000)
        .unwrap();
    let attempts_before = store.outbox_get(mine).unwrap().unwrap().attempts;

    assert_eq!(
        store
            .outbox_redrive_unacked([1; ADDRESS_LEN], 50_000)
            .unwrap(),
        1
    );
    let due = store.outbox_due_unacked(50_000, 10).unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].id, mine);
    assert_eq!(
        due[0].attempts, attempts_before,
        "re-drive is not a new attempt"
    );
    assert!(store.outbox_has_unacked([1; ADDRESS_LEN]).unwrap());
    assert!(
        !store.outbox_has_unacked([2; ADDRESS_LEN]).unwrap(),
        "a normal outbox row does not count in the secure queue",
    );

    // A repeated re-drive on an already-ready row changes nothing.
    assert_eq!(
        store
            .outbox_redrive_unacked([1; ADDRESS_LEN], 50_000)
            .unwrap(),
        0
    );
}

/// `DELIVERY-REDRIVE-POLICY`: a narrow re-drive followed by a wide one give a
/// split of the pulled-in rows with no remainder — it is in this order that the
/// `node.redrive_*` metric holds, distinguishing the policy arms. Mix up the
/// order and the wide one takes both rows while the narrow one gets nothing:
/// the wide arm's cost becomes indistinguishable from zero, and nothing breaks.
#[test]
fn narrow_then_wide_redrive_splits_rows_without_remainder() {
    let store = Store::open_in_memory().unwrap();
    let fresh = store.outbox_insert([1; ADDRESS_LEN], b"a", 1000).unwrap();
    let retried = store.outbox_insert([1; ADDRESS_LEN], b"b", 1000).unwrap();
    store
        .outbox_promote_to_in_flight_until(fresh, 3_600_000)
        .unwrap();
    store
        .outbox_promote_to_in_flight_until(retried, 3_600_000)
        .unwrap();
    // One row has already missed its deadline ⇒ attempts > 1, the ACK window is closed.
    store.outbox_reschedule_unacked(retried, 3_600_000).unwrap();

    assert_eq!(
        store
            .outbox_redrive_retried([1; ADDRESS_LEN], 50_000)
            .unwrap(),
        1,
        "the narrow arm takes only a row with a closed ACK window"
    );
    assert_eq!(
        store
            .outbox_redrive_unacked([1; ADDRESS_LEN], 50_000)
            .unwrap(),
        1,
        "the wide one gets exactly the remainder — the row in the open window"
    );
    assert_eq!(
        store
            .outbox_redrive_unacked([1; ADDRESS_LEN], 50_000)
            .unwrap(),
        0,
        "nothing more to pull"
    );
    let due: Vec<i64> = store
        .outbox_due_unacked(50_000, 10)
        .unwrap()
        .into_iter()
        .map(|r| r.id)
        .collect();
    assert!(due.contains(&fresh) && due.contains(&retried));
}

#[test]
fn reschedule_keeps_row_in_flight_and_grows_attempts() {
    let store = Store::open_in_memory().unwrap();
    let id = store.outbox_insert([1; ADDRESS_LEN], b"a", 1000).unwrap();
    store.outbox_promote_to_in_flight_until(id, 5_000).unwrap();

    assert!(store.outbox_reschedule_unacked(id, 65_000).unwrap());
    let e = store.outbox_get(id).unwrap().unwrap();
    assert_eq!(e.status, Status::InFlight, "we do not go into pending");
    assert_eq!(e.attempts, 2);
    assert_eq!(e.next_attempt_at_ms, 65_000);
    assert!(store.outbox_due_unacked(64_999, 10).unwrap().is_empty());

    // A delivered row has nothing left to carry over.
    store.outbox_mark_delivered(id, ProofKind::Lxmf).unwrap();
    assert!(!store.outbox_reschedule_unacked(id, 99_000).unwrap());
}

#[test]
fn claim_due_promotes_to_in_flight() {
    let mut store = Store::open_in_memory().unwrap();
    store.outbox_insert([1; ADDRESS_LEN], b"a", 1000).unwrap();
    store.outbox_insert([2; ADDRESS_LEN], b"b", 1500).unwrap();
    let due = store.outbox_claim_due(1200, 10).unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].dest_hash, [1; ADDRESS_LEN]);
    assert_eq!(due[0].status, Status::InFlight);
    assert_eq!(due[0].attempts, 1);
    // Second call — no pending in due-window
    let due2 = store.outbox_claim_due(1200, 10).unwrap();
    assert!(due2.is_empty());
}

#[test]
fn mark_failed_returns_to_pending() {
    let mut store = Store::open_in_memory().unwrap();
    let id = store.outbox_insert([1; ADDRESS_LEN], b"hi", 1000).unwrap();
    store.outbox_claim_due(1000, 10).unwrap();
    store
        .outbox_mark_failed(id, Some(5000), "tcp closed")
        .unwrap();
    let e = store.outbox_get(id).unwrap().unwrap();
    assert_eq!(e.status, Status::Pending);
    assert_eq!(e.next_attempt_at_ms, 5000);
    assert_eq!(e.last_error.as_deref(), Some("tcp closed"));
    // Re-claim at t=5000 increments attempts.
    let due = store.outbox_claim_due(5000, 10).unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].attempts, 2);
}

#[test]
fn mark_failed_none_marks_dead() {
    let mut store = Store::open_in_memory().unwrap();
    let id = store.outbox_insert([1; ADDRESS_LEN], b"hi", 1000).unwrap();
    store.outbox_claim_due(1000, 10).unwrap();
    store.outbox_mark_failed(id, None, "max attempts").unwrap();
    let e = store.outbox_get(id).unwrap().unwrap();
    assert_eq!(e.status, Status::Dead);
}

#[test]
fn proof_packet_then_lxmf() {
    let mut store = Store::open_in_memory().unwrap();
    let id = store.outbox_insert([1; ADDRESS_LEN], b"hi", 1000).unwrap();
    store.outbox_claim_due(1000, 10).unwrap();

    store.outbox_mark_delivered(id, ProofKind::Packet).unwrap();
    assert_eq!(
        store.outbox_get(id).unwrap().unwrap().status,
        Status::DeliveredPacket
    );

    store.outbox_mark_delivered(id, ProofKind::Lxmf).unwrap();
    assert_eq!(
        store.outbox_get(id).unwrap().unwrap().status,
        Status::DeliveredLxmf
    );
}

#[test]
fn insert_with_send_id_roundtrip() {
    let store = Store::open_in_memory().unwrap();
    let id = store
        .outbox_insert_with_send_id(
            "sid-1",
            [0x22; ADDRESS_LEN],
            b"payload",
            Some(b"subj"),
            b"hello",
            1000,
        )
        .unwrap();
    let by_id = store.outbox_get(id).unwrap().unwrap();
    assert_eq!(by_id.send_id.as_deref(), Some("sid-1"));
    assert_eq!(by_id.content.as_deref(), Some(b"hello".as_ref()));
    assert_eq!(by_id.title.as_deref(), Some(b"subj".as_ref()));
    let by_sid = store.outbox_get_by_send_id("sid-1").unwrap().unwrap();
    assert_eq!(by_sid.id, id);
    assert_eq!(by_sid.dest_hash, [0x22; ADDRESS_LEN]);
    assert_eq!(by_sid.content.as_deref(), Some(b"hello".as_ref()));
    assert!(store.outbox_get_by_send_id("missing").unwrap().is_none());
}

/// PROD-STORE-TX: `outbox_insert_full` writes all derived fields in one
/// atomic INSERT (previously — insert_with_send_id + 4 setters).
#[test]
fn insert_full_roundtrips_all_fields() {
    let store = Store::open_in_memory().unwrap();
    let id = store
        .outbox_insert_full(OutboxInsertFull {
            send_id: "sid-full",
            dest_hash: [0x33; ADDRESS_LEN],
            payload: b"wire-bytes",
            payload_kind: PayloadKind::RawLxmf,
            title: Some(b"subj"),
            content: b"body",
            now_ms: 2000,
            expires_at_ms: Some(7000),
            reply_to: None,
            reply_quote: Some(b"quoted"),
            lxmf_timestamp_f64: Some(1750000000.25),
            image_bytes: Some(b"\x89PNGx"),
            image_type: Some("png"),
            file_name: Some(b"a.bin"),
            file_bytes: Some(b"\x00\x01\x02"),
            file_id: None,
            voice: false,
        })
        .unwrap();
    let e = store.outbox_get(id).unwrap().unwrap();
    assert_eq!(e.send_id.as_deref(), Some("sid-full"));
    assert_eq!(e.dest_hash, [0x33; ADDRESS_LEN]);
    assert_eq!(e.payload, b"wire-bytes");
    assert_eq!(e.payload_kind, PayloadKind::RawLxmf);
    assert_eq!(e.content.as_deref(), Some(b"body".as_ref()));
    assert_eq!(e.title.as_deref(), Some(b"subj".as_ref()));
    assert_eq!(e.status, Status::Pending);
    assert_eq!(e.attempts, 0);
    assert_eq!(e.reply_quote.as_deref(), Some(b"quoted".as_ref()));
    assert_eq!(e.lxmf_timestamp_f64, Some(1750000000.25));
    assert_eq!(e.image_bytes.as_deref(), Some(b"\x89PNGx".as_ref()));
    assert_eq!(e.image_type.as_deref(), Some("png"));
    assert_eq!(e.file_name.as_deref(), Some(b"a.bin".as_ref()));
    assert_eq!(e.file_bytes.as_deref(), Some(b"\x00\x01\x02".as_ref()));
    // expires_at_ms (not in OutboxEntry — read the column directly).
    let exp: Option<i64> = store
        .conn
        .query_row(
            "SELECT expires_at_ms FROM outbox WHERE id = ?1",
            params![id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(exp, Some(7000));
}

// ── PROD-ANDROID-ATTACH-RAM: lite-list + lazy get_attachment ─────────

/// `outbox_list_lite` does NOT carry attachment bytes, but gives size + metadata;
/// full `outbox_list` carries the bytes AND the sizes.
#[test]
fn outbox_list_lite_omits_bytes_keeps_size() {
    let store = Store::open_in_memory().unwrap();
    store
        .outbox_insert_full(OutboxInsertFull {
            send_id: "sid-lite",
            dest_hash: [6; ADDRESS_LEN],
            payload: b"wire",
            payload_kind: PayloadKind::DataPacket,
            title: None,
            content: b"body",
            now_ms: 1000,
            expires_at_ms: None,
            reply_to: None,
            reply_quote: None,
            lxmf_timestamp_f64: Some(50.0),
            image_bytes: Some(b"\x89PNG-12byte"), // 11
            image_type: Some("png"),
            file_name: Some(b"x.bin"),
            file_bytes: Some(b"%PDF-data!"), // 10
            file_id: None,
            voice: false,
        })
        .unwrap();

    let lite = &store.outbox_list_lite(10).unwrap()[0];
    assert!(lite.image_bytes.is_none(), "lite does not load image_bytes");
    assert!(lite.file_bytes.is_none(), "lite does not load file_bytes");
    assert_eq!(lite.image_size, Some(11));
    assert_eq!(lite.file_size, Some(10));
    assert_eq!(lite.image_type.as_deref(), Some("png"));
    assert_eq!(lite.file_name.as_deref(), Some(&b"x.bin"[..]));
    assert_eq!(lite.content.as_deref(), Some(&b"body"[..]));

    let full = &store.outbox_list(10).unwrap()[0];
    assert_eq!(full.image_bytes.as_deref(), Some(&b"\x89PNG-12byte"[..]));
    assert_eq!(full.file_bytes.as_deref(), Some(&b"%PDF-data!"[..]));
    assert_eq!(full.image_size, Some(11), "full derives size from the blob");
    assert_eq!(full.file_size, Some(10));
}

/// `outbox_get_attachment` loads the bytes by (dest, lxmf_ts); None for a miss.
#[test]
fn outbox_get_attachment_roundtrip_and_missing() {
    let store = Store::open_in_memory().unwrap();
    let dest = [0xDD; ADDRESS_LEN];
    store
        .outbox_insert_full(OutboxInsertFull {
            send_id: "sid-att",
            dest_hash: dest,
            payload: b"wire",
            payload_kind: PayloadKind::DataPacket,
            title: None,
            content: b"c",
            now_ms: 1000,
            expires_at_ms: None,
            reply_to: None,
            reply_quote: None,
            lxmf_timestamp_f64: Some(3.25),
            image_bytes: Some(b"img-bytes"),
            image_type: Some("jpg"),
            file_name: Some(b"a.bin"),
            file_bytes: Some(b"file-bytes"),
            file_id: None,
            voice: false,
        })
        .unwrap();

    let got = store.outbox_get_attachment(dest, 3.25).unwrap().unwrap();
    assert_eq!(got.image_bytes.as_deref(), Some(&b"img-bytes"[..]));
    assert_eq!(got.image_type.as_deref(), Some("jpg"));
    assert_eq!(got.file_name.as_deref(), Some(&b"a.bin"[..]));
    assert_eq!(got.file_bytes.as_deref(), Some(&b"file-bytes"[..]));
    assert!(store.outbox_get_attachment(dest, 9.9).unwrap().is_none());
    assert!(store
        .outbox_get_attachment([0xEE; ADDRESS_LEN], 3.25)
        .unwrap()
        .is_none());
}

#[test]
fn insert_with_duplicate_send_id_fails() {
    let store = Store::open_in_memory().unwrap();
    store
        .outbox_insert_with_send_id("sid-dup", [1; ADDRESS_LEN], b"a", None, b"a", 1000)
        .unwrap();
    let err = store
        .outbox_insert_with_send_id("sid-dup", [2; ADDRESS_LEN], b"b", None, b"b", 1001)
        .unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("UNIQUE") || msg.contains("constraint"),
        "expected UNIQUE constraint failure, got: {msg}"
    );
}

#[test]
fn legacy_insert_has_null_send_id_and_can_be_filled_in() {
    let store = Store::open_in_memory().unwrap();
    let id = store
        .outbox_insert([3; ADDRESS_LEN], b"legacy", 500)
        .unwrap();
    let e = store.outbox_get(id).unwrap().unwrap();
    assert!(e.send_id.is_none());
    store.outbox_set_send_id(id, "sid-late").unwrap();
    let e = store.outbox_get(id).unwrap().unwrap();
    assert_eq!(e.send_id.as_deref(), Some("sid-late"));
    // A repeated set_send_id with a different value is ignored (idempotency guard).
    store.outbox_set_send_id(id, "sid-other").unwrap();
    let e = store.outbox_get(id).unwrap().unwrap();
    assert_eq!(e.send_id.as_deref(), Some("sid-late"));
}

#[test]
fn update_payload_replaces_bytes() {
    let store = Store::open_in_memory().unwrap();
    let id = store
        .outbox_insert_with_send_id("sid-x", [5; ADDRESS_LEN], b"", None, b"draft", 1000)
        .unwrap();
    store
        .outbox_update_payload(id, b"refilled wire", PayloadKind::PropagationEnvelope)
        .unwrap();
    let e = store.outbox_get(id).unwrap().unwrap();
    assert_eq!(e.payload, b"refilled wire");
    // `OUTBOX-PAYLOAD-KIND`: the kind moves together with the bytes.
    assert_eq!(e.payload_kind, PayloadKind::PropagationEnvelope);
    // We do not touch the status — it must remain pending.
    assert_eq!(e.status, Status::Pending);
}

/// `OUTBOX-PAYLOAD-KIND`: every reader carries the kind the writer stated,
/// and every insert path states one. Non-default kinds are used where the
/// API allows, so a reader that silently fell back to the column default
/// (`Empty`) or to the legacy meaning (`DataPacket`) would be caught.
#[test]
fn payload_kind_is_what_the_writer_said_on_every_read_path() {
    let mut store = Store::open_in_memory().unwrap();
    let dest = [0x5C; ADDRESS_LEN];
    let full = |send_id, kind| OutboxInsertFull {
        send_id,
        dest_hash: dest,
        payload: b"bytes",
        payload_kind: kind,
        title: None,
        content: b"body",
        now_ms: 1000,
        expires_at_ms: None,
        reply_to: None,
        reply_quote: None,
        lxmf_timestamp_f64: None,
        image_bytes: None,
        image_type: None,
        file_name: None,
        file_bytes: None,
        file_id: None,
        voice: false,
    };
    let raw = store
        .outbox_insert_full(full("sid-raw", PayloadKind::RawLxmf))
        .unwrap();
    let envelope = store
        .outbox_insert_full(full("sid-env", PayloadKind::PropagationEnvelope))
        .unwrap();
    let legacy = store.outbox_insert(dest, b"wire", 1000).unwrap();
    let with_send_id = store
        .outbox_insert_with_send_id("sid-legacy", dest, b"wire", None, b"c", 1000)
        .unwrap();
    let note = store
        .outbox_insert_local_note("sid-note", dest, b"note", 1000)
        .unwrap();
    store
        .outbox_insert_awaiting_transport(full("sid-wait", PayloadKind::Empty))
        .unwrap();

    let expected = [
        (raw, PayloadKind::RawLxmf),
        (envelope, PayloadKind::PropagationEnvelope),
        (legacy, PayloadKind::DataPacket),
        (with_send_id, PayloadKind::DataPacket),
        (note, PayloadKind::Empty),
    ];
    for (id, kind) in expected {
        assert_eq!(store.outbox_get(id).unwrap().unwrap().payload_kind, kind);
    }
    assert_eq!(
        store
            .outbox_get_by_send_id("sid-env")
            .unwrap()
            .unwrap()
            .payload_kind,
        PayloadKind::PropagationEnvelope
    );
    let by_id = |rows: Vec<OutboxEntry>| -> Vec<(i64, PayloadKind)> {
        rows.into_iter().map(|e| (e.id, e.payload_kind)).collect()
    };
    let lite = by_id(store.outbox_list_lite(10).unwrap());
    let list = by_id(store.outbox_list(10).unwrap());
    // `content IS NOT NULL` keeps legacy `outbox_insert` out of both lists.
    assert_eq!(lite.len(), 5, "feed: {lite:?}");
    assert_eq!(lite, list, "lite and full read kind from different indices");
    assert!(lite.contains(&(envelope, PayloadKind::PropagationEnvelope)));
    assert_eq!(
        by_id(store.outbox_list_awaiting_transport(10).unwrap())[0].1,
        PayloadKind::Empty
    );
    let pending = by_id(store.outbox_list_pending(2000, 10).unwrap());
    assert!(
        pending.contains(&(raw, PayloadKind::RawLxmf)),
        "{pending:?}"
    );
    let claimed = by_id(store.outbox_claim_due(2000, 10).unwrap());
    assert!(claimed.contains(&(envelope, PayloadKind::PropagationEnvelope)));
    assert_eq!(claimed.len(), 4, "claim_due: {claimed:?}");
}

#[test]
fn payload_kind_roundtrips_through_its_stored_integer() {
    for kind in [
        PayloadKind::Empty,
        PayloadKind::DataPacket,
        PayloadKind::RawLxmf,
        PayloadKind::PropagationEnvelope,
        PayloadKind::SignedLxmf,
    ] {
        assert_eq!(PayloadKind::from_i64(kind.as_i64()), Some(kind));
    }
    assert_eq!(PayloadKind::from_i64(-1), None);
}

#[test]
fn resurrect_in_flight_moves_rows_back_to_pending() {
    let mut store = Store::open_in_memory().unwrap();
    store.outbox_insert([1; ADDRESS_LEN], b"a", 1000).unwrap();
    store.outbox_insert([2; ADDRESS_LEN], b"b", 1000).unwrap();
    store.outbox_insert([3; ADDRESS_LEN], b"c", 1000).unwrap();
    // Promote the first two to in_flight via claim_due (the old path).
    let due = store.outbox_claim_due(1000, 2).unwrap();
    assert_eq!(due.len(), 2);
    // Resurrect must return them to pending; the third (already pending) is untouched.
    let n = store.outbox_resurrect_in_flight(5000).unwrap();
    assert_eq!(n, 2);
    for id in [1, 2, 3] {
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.status, Status::Pending);
        // Resurrected rows get next_attempt = now (5000); the third — 1000 (original).
        let expected = if id == 3 { 1000 } else { 5000 };
        assert_eq!(e.next_attempt_at_ms, expected, "row {id}");
    }
}

#[test]
fn list_pending_returns_due_rows_ordered() {
    let store = Store::open_in_memory().unwrap();
    // next_attempt_at_ms is set = created_at_ms.
    store
        .outbox_insert([1; ADDRESS_LEN], b"early", 1000)
        .unwrap();
    store
        .outbox_insert([2; ADDRESS_LEN], b"later", 2000)
        .unwrap();
    store
        .outbox_insert([3; ADDRESS_LEN], b"toolate", 5000)
        .unwrap();
    // now=2500: id=1 and id=2 must come back, in next_attempt_at_ms ASC order.
    let rows = store.outbox_list_pending(2500, 10).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].dest_hash, [1; ADDRESS_LEN]);
    assert_eq!(rows[1].dest_hash, [2; ADDRESS_LEN]);
    // Limit cap.
    let rows = store.outbox_list_pending(2500, 1).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].dest_hash, [1; ADDRESS_LEN]);
}

#[test]
fn outbox_list_returns_all_ordered_skips_null_content() {
    let store = Store::open_in_memory().unwrap();
    // Two v3 rows with plaintext (different created_at_ms) + one legacy without content.
    store
        .outbox_insert_with_send_id("s2", [2; ADDRESS_LEN], b"w2", None, b"second", 2000)
        .unwrap();
    store
        .outbox_insert_with_send_id("s1", [1; ADDRESS_LEN], b"w1", Some(b"t"), b"first", 1000)
        .unwrap();
    store
        .outbox_insert([9; ADDRESS_LEN], b"legacy-wire", 1500)
        .unwrap();
    let rows = store.outbox_list(10).unwrap();
    // legacy (content NULL) is excluded; order created_at_ms ASC.
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].content.as_deref(), Some(b"first".as_ref()));
    assert_eq!(rows[0].title.as_deref(), Some(b"t".as_ref()));
    assert_eq!(rows[1].content.as_deref(), Some(b"second".as_ref()));
    assert_eq!(rows[1].title, None);
    // Limit cap. HISTORY-OUTBOX-CAP-KEEPS-OLDEST: before the fix this was
    // `"first"` — the test recorded the defect itself as the expected behaviour.
    // The history cap must keep the FRESHEST, so with limit=1 the
    // last message survives, not the first.
    let one = store.outbox_list(1).unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].content.as_deref(), Some(b"second".as_ref()));
}

/// `HISTORY-OUTBOX-CAP-KEEPS-OLDEST`: both history feeds must cut the
/// table from ONE end — the fresh stays, the old falls off.
/// Before the fix, `outbox_*` cut from the opposite end relative to
/// `inbox_*`, and with the cap hit the user saw the beginning of the conversation
/// instead of its end.
///
/// Both variants are checked (`outbox_list` and `outbox_list_lite`): this is one
/// defect class at two sites, not a single function.
#[test]
fn history_cap_keeps_newest_in_both_feeds() {
    let store = Store::open_in_memory().unwrap();
    for i in 1..=5i64 {
        store
            .outbox_insert_with_send_id(
                &format!("s{i}"),
                [i as u8; ADDRESS_LEN],
                b"wire",
                None,
                format!("msg{i}").as_bytes(),
                i * 1000,
            )
            .unwrap();
        store
            .inbox_insert(
                [i as u8; ADDRESS_LEN],
                None,
                format!("in{i}").as_bytes(),
                i * 1000,
            )
            .unwrap();
    }

    let full = store.outbox_list(2).unwrap();
    let lite = store.outbox_list_lite(2).unwrap();
    for (label, rows) in [("outbox_list", &full), ("outbox_list_lite", &lite)] {
        let texts: Vec<_> = rows
            .iter()
            .map(|r| String::from_utf8(r.content.clone().unwrap()).unwrap())
            .collect();
        assert_eq!(
            texts,
            vec!["msg4".to_string(), "msg5".to_string()],
            "{label}: the cap must keep the fresh ones and return them oldest→newest"
        );
    }

    // Control for the second end of the class: inbox already cut correctly, and this
    // row guards that the outbox fix did not split the feeds again.
    let inbox = store.inbox_list_lite(2).unwrap();
    let inbox_texts: Vec<_> = inbox
        .iter()
        .map(|r| String::from_utf8(r.content.clone()).unwrap())
        .collect();
    assert_eq!(
        inbox_texts,
        vec!["in5".to_string(), "in4".to_string()],
        "inbox_list_lite returns the fresh ones (DESC order is its own contract)"
    );
}

#[test]
fn promote_to_in_flight_targeted() {
    let store = Store::open_in_memory().unwrap();
    let id = store.outbox_insert([1; ADDRESS_LEN], b"x", 1000).unwrap();
    // Pending → in_flight, attempts++.
    assert!(store.outbox_promote_to_in_flight(id).unwrap());
    let e = store.outbox_get(id).unwrap().unwrap();
    assert_eq!(e.status, Status::InFlight);
    assert_eq!(e.attempts, 1);
    // A repeated promote does not work (status is already in_flight).
    assert!(!store.outbox_promote_to_in_flight(id).unwrap());
    let e = store.outbox_get(id).unwrap().unwrap();
    assert_eq!(e.attempts, 1, "attempts must not double-increment");
    // A non-existent id → false without an error.
    assert!(!store.outbox_promote_to_in_flight(9999).unwrap());
}

#[test]
fn mark_dead_works_from_pending() {
    let store = Store::open_in_memory().unwrap();
    let id = store.outbox_insert([1; ADDRESS_LEN], b"x", 1000).unwrap();
    // The row stays pending — outbox_mark_failed(_, None, _) will not fire
    // here (guard on in_flight), but outbox_mark_dead must fire.
    store.outbox_mark_dead(id, "NoPath exhausted").unwrap();
    let e = store.outbox_get(id).unwrap().unwrap();
    assert_eq!(e.status, Status::Dead);
    assert_eq!(e.last_error.as_deref(), Some("NoPath exhausted"));
}

/// PKT-F9: one failed transmission attempt buries a one-shot send,
/// but NOT a row of the long-lived queue — that one waits for its TTL and retries.
#[test]
fn mark_dead_unless_queued_spares_the_delivery_queue() {
    let store = Store::open_in_memory().unwrap();

    // A one-shot send (no msg_hash) dies, as before.
    let one_shot = store.outbox_insert([1; ADDRESS_LEN], b"x", 1000).unwrap();
    assert!(store
        .outbox_mark_dead_unless_queued(one_shot, "LinkProof timeout")
        .unwrap());
    let e = store.outbox_get(one_shot).unwrap().unwrap();
    assert_eq!(e.status, Status::Dead);
    assert_eq!(e.last_error.as_deref(), Some("LinkProof timeout"));

    // A queue row (msg_hash present, in_flight with an ACK deadline) survives:
    // neither the status, nor the deadline, nor last_error is touched.
    let queued = store.outbox_insert([2; ADDRESS_LEN], b"y", 1000).unwrap();
    store.outbox_set_msg_hash(queued, &[7u8; 16]).unwrap();
    store
        .outbox_promote_to_in_flight_until(queued, 31_000)
        .unwrap();
    assert!(!store
        .outbox_mark_dead_unless_queued(queued, "LinkProof timeout")
        .unwrap());
    let e = store.outbox_get(queued).unwrap().unwrap();
    assert_eq!(
        e.status,
        Status::InFlight,
        "the queue row survived the refusal"
    );
    assert_eq!(e.last_error, None);
    assert_eq!(
        store.outbox_due_unacked(31_000, 10).unwrap().len(),
        1,
        "the delivery tick still sees it as awaiting ACK"
    );

    // The queue's own verdict (TTL) remains unconditional.
    store
        .outbox_mark_dead(queued, "истёк срок ожидания")
        .unwrap();
    assert_eq!(
        store.outbox_get(queued).unwrap().unwrap().status,
        Status::Dead
    );
}

#[test]
fn packet_proof_does_not_downgrade_lxmf() {
    let mut store = Store::open_in_memory().unwrap();
    let id = store.outbox_insert([1; ADDRESS_LEN], b"hi", 1000).unwrap();
    store.outbox_claim_due(1000, 10).unwrap();
    store.outbox_mark_delivered(id, ProofKind::Lxmf).unwrap();
    // Out-of-order: Packet-PROOF arrived after LXMF-PROOF — ignored.
    store.outbox_mark_delivered(id, ProofKind::Packet).unwrap();
    assert_eq!(
        store.outbox_get(id).unwrap().unwrap().status,
        Status::DeliveredLxmf
    );
}

// ── PROD-STORE-RETENTION: outbox_gc + attachment size cap ────────────

#[test]
fn outbox_gc_keeps_newest_n() {
    let mut store = Store::open_in_memory().unwrap();
    // 4 rows, created_at_ms = 100..400, all delivered.
    let mut ids = Vec::new();
    for i in 1..=4 {
        ids.push(
            store
                .outbox_insert(
                    [i as u8; ADDRESS_LEN],
                    format!("p{i}").as_bytes(),
                    (i as i64) * 100,
                )
                .unwrap(),
        );
    }
    store.outbox_claim_due(9_999, 10).unwrap();
    for id in &ids {
        store.outbox_mark_delivered(*id, ProofKind::Lxmf).unwrap();
    }
    // Keep the 1 freshest → delete 3.
    let removed = store.outbox_gc(1).unwrap();
    assert_eq!(removed, 3);
    // Only p4 (created_at=400) is left.
    assert!(store.outbox_get(ids[3]).unwrap().is_some());
    assert!(store.outbox_get(ids[2]).unwrap().is_none());
    assert_eq!(store.outbox_gc(1).unwrap(), 0, "repeated GC — no-op");
    assert_eq!(store.outbox_gc(0).unwrap(), 1);
}

/// AUDIT-4: the retention cap is for history, not for the queue. A row
/// still waiting to go out survives however many newer rows push it past
/// `keep`; its own way out is the queue's TTL verdict (`dead`).
#[test]
fn outbox_gc_spares_rows_not_yet_sent() {
    let mut store = Store::open_in_memory().unwrap();
    let mut newer = Vec::new();
    for i in 3..=6u8 {
        let id = store
            .outbox_insert([i; ADDRESS_LEN], b"newer", i as i64 * 100)
            .unwrap();
        newer.push(id);
    }
    store.outbox_claim_due(9_999, 10).unwrap();
    for id in &newer {
        store.outbox_mark_delivered(*id, ProofKind::Lxmf).unwrap();
    }
    let pending = store
        .outbox_insert([1; ADDRESS_LEN], b"pending", 100)
        .unwrap();
    let in_flight = store
        .outbox_insert([2; ADDRESS_LEN], b"flight", 200)
        .unwrap();
    assert!(store.outbox_promote_to_in_flight(in_flight).unwrap());
    assert_eq!(
        store.outbox_get(pending).unwrap().unwrap().status,
        Status::Pending
    );

    assert_eq!(store.outbox_gc(1).unwrap(), 3, "three delivered rows go");
    assert!(
        store.outbox_get(pending).unwrap().is_some(),
        "pending survives"
    );
    assert!(
        store.outbox_get(in_flight).unwrap().is_some(),
        "in_flight survives"
    );
    assert!(store.outbox_get(newer[3]).unwrap().is_some(), "newest kept");
}

/// AUDIT-4: `dead` is a verdict on a row that never got through. A late
/// verdict (queue TTL, an exhausted pathfinder) on a row the peer already
/// proved must not turn "delivered" into "not delivered".
#[test]
fn mark_dead_leaves_a_delivered_row_alone() {
    let mut store = Store::open_in_memory().unwrap();
    let id = store.outbox_insert([1; ADDRESS_LEN], b"x", 1000).unwrap();
    store.outbox_claim_due(1000, 10).unwrap();
    store.outbox_mark_delivered(id, ProofKind::Packet).unwrap();
    store.outbox_mark_dead(id, "истёк срок ожидания").unwrap();
    let e = store.outbox_get(id).unwrap().unwrap();
    assert_eq!(e.status, Status::DeliveredPacket);
    assert_eq!(e.last_error, None);
}

#[test]
fn outbox_set_attachment_rejects_oversized_blob() {
    use crate::{StoreError, MAX_ATTACH_BYTES};
    let store = Store::open_in_memory().unwrap();
    let id = store
        .outbox_insert_with_send_id("sid", [1; ADDRESS_LEN], b"w", None, b"body", 1000)
        .unwrap();
    let big = vec![0u8; MAX_ATTACH_BYTES + 1];
    let err = store
        .outbox_set_attachment(id, Some(&big), Some("png"), None, None)
        .unwrap_err();
    assert!(matches!(
        err,
        StoreError::AttachmentTooLarge { size, max }
            if size == MAX_ATTACH_BYTES + 1 && max == MAX_ATTACH_BYTES
    ));
    // The attachment is not written, the text is intact.
    let e = store.outbox_get(id).unwrap().unwrap();
    assert!(e.image_bytes.is_none());
    assert_eq!(e.content.as_deref(), Some(b"body".as_ref()));
    // file_bytes is checked too.
    let err2 = store
        .outbox_set_attachment(id, None, None, Some(b"f.bin"), Some(&big))
        .unwrap_err();
    assert!(matches!(err2, StoreError::AttachmentTooLarge { .. }));
    assert!(store.outbox_get(id).unwrap().unwrap().file_bytes.is_none());
    // At the limit — OK.
    let ok = vec![0u8; MAX_ATTACH_BYTES];
    store
        .outbox_set_attachment(id, Some(&ok), Some("png"), None, None)
        .unwrap();
    assert_eq!(
        store
            .outbox_get(id)
            .unwrap()
            .unwrap()
            .image_bytes
            .as_deref()
            .map(|b| b.len()),
        Some(MAX_ATTACH_BYTES)
    );
}

// ── SEC-1 Tier-2 S4b (outbox at-rest) ─────────────────────────────────

fn tmpdb() -> std::path::PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-store-ob-{}-{}.db",
        std::process::id(),
        rand::random::<u64>()
    ));
    p
}
fn dek() -> [u8; 32] {
    [0x3E; 32]
}
fn raw_payload(s: &Store, id: i64) -> Vec<u8> {
    s.conn
        .query_row("SELECT payload FROM outbox WHERE id=?1", params![id], |r| {
            r.get(0)
        })
        .unwrap()
}

#[test]
fn sealed_roundtrip_disk_is_ciphertext() {
    let path = tmpdb();
    {
        let s = Store::open(&path, Some(dek())).unwrap();
        let id = s
            .outbox_insert_with_send_id(
                "sid",
                [7; ADDRESS_LEN],
                b"wire-bytes",
                Some(b"subj"),
                b"body-text",
                1000,
            )
            .unwrap();
        let raw = raw_payload(&s, id);
        assert!(
            min_crypto::at_rest::is_sealed(&raw),
            "payload sealed on disk"
        );
        assert!(!raw.windows(10).any(|w| w == b"wire-bytes"));
        // get / get_by_send_id / list decrypt byte-exact.
        let e = s.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.payload, b"wire-bytes");
        assert_eq!(e.content.as_deref(), Some(b"body-text".as_ref()));
        assert_eq!(e.title.as_deref(), Some(b"subj".as_ref()));
        assert_eq!(
            s.outbox_get_by_send_id("sid").unwrap().unwrap().payload,
            b"wire-bytes"
        );
        assert_eq!(
            s.outbox_list(10).unwrap()[0].content.as_deref(),
            Some(b"body-text".as_ref())
        );
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn claim_due_hot_path_decrypts_and_keeps_sealed() {
    let path = tmpdb();
    {
        let mut s = Store::open(&path, Some(dek())).unwrap();
        s.outbox_insert([1; ADDRESS_LEN], b"due-wire", 1000)
            .unwrap();
        let due = s.outbox_claim_due(1500, 10).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(
            due[0].payload, b"due-wire",
            "claim_due decrypted the payload"
        );
        assert_eq!(due[0].status, Status::InFlight);
        assert_eq!(due[0].attempts, 1);
        // On disk the payload remains sealed (the claim did not unseal it).
        assert!(min_crypto::at_rest::is_sealed(&raw_payload(&s, due[0].id)));
    }
    let _ = std::fs::remove_file(&path);
}

/// An unsealed payload under a DEK is refused on both read paths — the
/// `&self` one and the transaction of `outbox_claim_due` — and is not
/// migrated (TASK-174).
#[test]
fn unsealed_payload_under_a_dek_is_refused() {
    let path = tmpdb();
    let mut s = Store::open(&path, Some(dek())).unwrap();
    let id = s
        .outbox_insert_with_send_id("s", [2; ADDRESS_LEN], b"w", Some(b"t"), b"c", 500)
        .unwrap();
    assert_eq!(s.outbox_get(id).unwrap().unwrap().payload, b"w", "control");
    s.conn
        .execute(
            "UPDATE outbox SET payload = ?1 WHERE id = ?2",
            params![b"planted".to_vec(), id],
        )
        .unwrap();
    assert!(matches!(s.outbox_get(id), Err(crate::StoreError::Decrypt)));
    assert!(matches!(
        s.outbox_claim_due(i64::MAX, 10),
        Err(crate::StoreError::Decrypt)
    ));
    assert_eq!(raw_payload(&s, id), b"planted", "left as it was");
    drop(s);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn wrong_dek_errs_loud() {
    let path = tmpdb();
    let id = {
        let s = Store::open(&path, Some(dek())).unwrap();
        // With content (otherwise outbox_list filters content IS NOT NULL);
        // checked via outbox_get — without the content filter.
        s.outbox_insert_with_send_id("s", [1; ADDRESS_LEN], b"x", None, b"c", 1)
            .unwrap()
    };
    // META-1: a foreign DEK no longer opens the SQLCipher file at all;
    // the loud Decrypt now comes from Store::open, before any column.
    assert!(matches!(
        Store::open(&path, Some([0x99; 32])),
        Err(crate::StoreError::Decrypt)
    ));
    // The row itself is intact under the right key.
    let s = Store::open(&path, Some(dek())).unwrap();
    assert_eq!(s.outbox_get(id).unwrap().unwrap().payload, b"x");
    let _ = std::fs::remove_file(&path);
}

// ── MSGR-EPHEMERAL E1b: outbox_set_expires ───────────────────────────

#[test]
fn set_expires_then_purge_removes_only_expired() {
    let store = Store::open_in_memory().unwrap();
    let a = store.outbox_insert([1; ADDRESS_LEN], b"a", 1000).unwrap();
    let b = store.outbox_insert([2; ADDRESS_LEN], b"b", 1000).unwrap();
    store.outbox_set_expires(a, Some(500)).unwrap(); // expired by now=1000
                                                     // b — no TTL (NULL) → eternal.
    assert_eq!(store.purge_expired(1000).unwrap(), 1);
    assert!(
        store.outbox_get(a).unwrap().is_none(),
        "expired one removed"
    );
    assert!(store.outbox_get(b).unwrap().is_some(), "NULL-TTL survived");
}

#[test]
fn set_expires_none_clears_ttl() {
    let store = Store::open_in_memory().unwrap();
    let id = store.outbox_insert([1; ADDRESS_LEN], b"x", 1000).unwrap();
    store.outbox_set_expires(id, Some(100)).unwrap();
    store.outbox_set_expires(id, None).unwrap(); // clear the TTL
    assert_eq!(store.purge_expired(9_999).unwrap(), 0);
    assert!(store.outbox_get(id).unwrap().is_some());
}

#[test]
fn set_expires_nonexistent_is_noop() {
    let store = Store::open_in_memory().unwrap();
    store.outbox_set_expires(999, Some(1)).unwrap(); // no row → Ok
}

// ── MSGR-REPLY-persist (v7): outbox_set_reply_quote ──────────────────

#[test]
fn set_reply_quote_outbox_roundtrip_via_list_and_get() {
    let store = Store::open_in_memory().unwrap();
    let id = store
        .outbox_insert_with_send_id("sid", [1; ADDRESS_LEN], b"wire", None, b"my reply", 1000)
        .unwrap();
    assert!(store.outbox_get(id).unwrap().unwrap().reply_quote.is_none());
    store
        .outbox_set_reply_quote(id, Some(b"quoted bit"))
        .unwrap();
    assert_eq!(
        store
            .outbox_get(id)
            .unwrap()
            .unwrap()
            .reply_quote
            .as_deref(),
        Some(&b"quoted bit"[..])
    );
    assert_eq!(
        store.outbox_list(10).unwrap()[0].reply_quote.as_deref(),
        Some(&b"quoted bit"[..])
    );
    // Clear.
    store.outbox_set_reply_quote(id, None).unwrap();
    assert!(store.outbox_get(id).unwrap().unwrap().reply_quote.is_none());
}

#[test]
fn outbox_reply_quote_sealed_at_rest_and_survives_claim_due() {
    let path = tmpdb();
    {
        let mut s = Store::open(&path, Some(dek())).unwrap();
        let id = s
            .outbox_insert_with_send_id("sid", [1; ADDRESS_LEN], b"wire", None, b"body", 1000)
            .unwrap();
        s.outbox_set_reply_quote(id, Some(b"original-snippet"))
            .unwrap();
        // On disk: ciphertext.
        let raw: Vec<u8> = s
            .conn
            .query_row(
                "SELECT reply_quote FROM outbox WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(min_crypto::at_rest::is_sealed(&raw));
        assert!(!raw.windows(16).any(|w| w == b"original-snippet"));
        // claim_due decrypts reply_quote.
        let due = s.outbox_claim_due(1500, 10).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(
            due[0].reply_quote.as_deref(),
            Some(&b"original-snippet"[..])
        );
    }
    let _ = std::fs::remove_file(&path);
}

// ── MSGR-ATTACH/FILE persist (v17, bug-2): outbox_set_attachment ─────

#[test]
fn outbox_set_attachment_roundtrip_and_sealed() {
    let path = tmpdb();
    {
        let s = Store::open(&path, Some(dek())).unwrap();
        let id = s
            .outbox_insert_with_send_id("sid", [1; ADDRESS_LEN], b"wire", None, b"caption", 1000)
            .unwrap();
        assert!(s.outbox_get(id).unwrap().unwrap().image_bytes.is_none());
        s.outbox_set_attachment(
            id,
            Some(b"my-image"),
            Some("jpg"),
            Some(b"a.pdf"),
            Some(b"file-data"),
        )
        .unwrap();
        // get/list decrypt byte-exact.
        let e = s.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.image_bytes.as_deref(), Some(&b"my-image"[..]));
        assert_eq!(e.image_type.as_deref(), Some("jpg"));
        assert_eq!(e.file_name.as_deref(), Some(&b"a.pdf"[..]));
        assert_eq!(e.file_bytes.as_deref(), Some(&b"file-data"[..]));
        assert_eq!(
            s.outbox_list(10).unwrap()[0].image_bytes.as_deref(),
            Some(&b"my-image"[..])
        );
        // On disk image_bytes is ciphertext; image_type and the reaction too
        // (META-1).
        let raw_img: Vec<u8> = s
            .conn
            .query_row(
                "SELECT image_bytes FROM outbox WHERE id=?1",
                params![id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(min_crypto::at_rest::is_sealed(&raw_img));
        assert!(!raw_img.windows(8).any(|w| w == b"my-image"));
        s.outbox_set_lxmf_timestamp(id, 1.5).unwrap();
        s.outbox_set_reaction([1; ADDRESS_LEN], 1.5, ReactionSide::Theirs, "👍", 2_000)
            .unwrap();
        for col in ["image_type", "reaction_theirs_emoji"] {
            let (kind, raw): (String, Vec<u8>) = s
                .conn
                .query_row(
                    &format!("SELECT typeof({col}), CAST({col} AS BLOB) FROM outbox WHERE id=?1"),
                    params![id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(kind, "blob", "{col} sealed blob");
            assert!(min_crypto::at_rest::is_sealed(&raw), "{col} sealed");
        }
        let e = s.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.reaction_theirs_emoji.as_deref(), Some("👍"));
        let lite = &s.outbox_list_lite(10).unwrap()[0];
        assert_eq!(lite.image_type.as_deref(), Some("jpg"));
        assert_eq!(lite.reaction_theirs_emoji.as_deref(), Some("👍"));
        let att = s
            .outbox_get_attachment([1; ADDRESS_LEN], 1.5)
            .unwrap()
            .unwrap();
        assert_eq!(att.image_type.as_deref(), Some("jpg"));
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn mark_read_to_marks_only_le_cursor_and_known_timestamp() {
    // MSGR-READ S2: cursor cmp + NULL-skip + does not touch a foreign peer.
    let store = Store::open_in_memory().unwrap();
    let peer = [0xAA; ADDRESS_LEN];
    let other = [0xBB; ADDRESS_LEN];
    let id1 = store.outbox_insert(peer, b"a", 1000).unwrap();
    let id2 = store.outbox_insert(peer, b"b", 1100).unwrap();
    let id3 = store.outbox_insert(peer, b"c", 1200).unwrap();
    let id_other = store.outbox_insert(other, b"x", 1000).unwrap();
    store.outbox_set_lxmf_timestamp(id1, 100.0).unwrap();
    store.outbox_set_lxmf_timestamp(id2, 200.0).unwrap();
    // id3 without lxmf_timestamp ⇒ must be skipped.
    store.outbox_set_lxmf_timestamp(id_other, 50.0).unwrap();

    let marked = store.outbox_mark_read_to(peer, 150.0, 9999).unwrap();
    assert_eq!(marked, 1, "exactly id1 (ts=100 <= 150)");
    assert_eq!(
        store.outbox_get(id1).unwrap().unwrap().read_at_ms,
        Some(9999)
    );
    assert_eq!(
        store.outbox_get(id2).unwrap().unwrap().read_at_ms,
        None,
        "id2 ts=200 > cursor"
    );
    assert_eq!(
        store.outbox_get(id3).unwrap().unwrap().read_at_ms,
        None,
        "NULL ts is skipped"
    );
    assert_eq!(
        store.outbox_get(id_other).unwrap().unwrap().read_at_ms,
        None,
        "a foreign peer untouched",
    );
}

#[test]
fn mark_read_to_is_idempotent_does_not_overwrite() {
    // MSGR-READ S2: re-mark with the same or a larger cursor does not
    // update read_at_ms (read_at_ms IS NULL guard).
    let store = Store::open_in_memory().unwrap();
    let peer = [0xAA; ADDRESS_LEN];
    let id = store.outbox_insert(peer, b"a", 1000).unwrap();
    store.outbox_set_lxmf_timestamp(id, 100.0).unwrap();
    let first = store.outbox_mark_read_to(peer, 200.0, 5000).unwrap();
    assert_eq!(first, 1);
    let again = store.outbox_mark_read_to(peer, 200.0, 7777).unwrap();
    assert_eq!(again, 0, "already read — ignored");
    assert_eq!(
        store.outbox_get(id).unwrap().unwrap().read_at_ms,
        Some(5000),
        "original read_at_ms not overwritten",
    );
}

/// TASK-426: a "heard" receipt marks exactly the voice notes it names —
/// not the earlier ones (it is no cursor), not a text with a named stamp,
/// not another peer's voice — and marks each once; the lite history carries
/// the mark.
#[test]
fn mark_heard_marks_the_named_voices_only_and_once() {
    let store = Store::open_in_memory().unwrap();
    let peer = [0xAA; ADDRESS_LEN];
    let other = [0xBB; ADDRESS_LEN];
    let insert = |sid: &str, dest, at| {
        store
            .outbox_insert_with_send_id(sid, dest, b"wire", None, b"", at)
            .unwrap()
    };
    let first = insert("s1", peer, 1000);
    let second = insert("s2", peer, 1100);
    let text = insert("s3", peer, 1200);
    let foreign = insert("s4", other, 1300);
    for (id, ts, voice) in [
        (first, 100.0, true),
        (second, 200.0, true),
        (text, 150.0, false),
        (foreign, 200.0, true),
    ] {
        store.outbox_set_lxmf_timestamp(id, ts).unwrap();
        store
            .conn
            .execute(
                "UPDATE outbox SET voice = ?2 WHERE id = ?1",
                params![id, voice],
            )
            .unwrap();
    }
    let heard = |id| store.outbox_get(id).unwrap().unwrap().heard_at_ms;

    assert_eq!(
        store
            .outbox_mark_heard(peer, &[200.0, 150.0], 9000)
            .unwrap(),
        1
    );
    assert_eq!(heard(second), Some(9000), "the named voice");
    assert_eq!(heard(first), None, "an earlier voice is not under a cursor");
    assert_eq!(heard(text), None, "a text is never heard");
    assert_eq!(heard(foreign), None, "another peer's voice");

    assert_eq!(
        store.outbox_mark_heard(peer, &[200.0], 9999).unwrap(),
        0,
        "again"
    );
    assert_eq!(heard(second), Some(9000), "the first mark stays");

    let lite = store.outbox_list_lite(10).unwrap();
    let row = lite
        .iter()
        .find(|e| e.id == second)
        .expect("in the history");
    assert_eq!(row.heard_at_ms, Some(9000), "the lite history carries it");
}

// ── MSGR-REACT (v9): outbox_set_reaction ─────────────────────────────

#[test]
fn outbox_set_reaction_both_slots_independent_and_clear() {
    // mine/theirs are written to different columns; empty emoji = clear.
    let store = Store::open_in_memory().unwrap();
    let peer = [0xBB; ADDRESS_LEN];
    let id = store.outbox_insert(peer, b"hi", 1_000).unwrap();
    store.outbox_set_lxmf_timestamp(id, 1.5).unwrap();

    let n = store
        .outbox_set_reaction(peer, 1.5, ReactionSide::Theirs, "👍", 2_000)
        .unwrap();
    assert_eq!(n, 1);
    let row = store.outbox_get(id).unwrap().unwrap();
    assert_eq!(row.reaction_theirs_emoji.as_deref(), Some("👍"));
    assert_eq!(row.reaction_theirs_at_ms, Some(2_000));
    assert!(row.reaction_mine_emoji.is_none());

    // Add mine separately.
    let n = store
        .outbox_set_reaction(peer, 1.5, ReactionSide::Mine, "🔥", 2_500)
        .unwrap();
    assert_eq!(n, 1);
    let row = store.outbox_get(id).unwrap().unwrap();
    assert_eq!(
        row.reaction_theirs_emoji.as_deref(),
        Some("👍"),
        "theirs untouched"
    );
    assert_eq!(row.reaction_mine_emoji.as_deref(), Some("🔥"));

    // Clear theirs (empty emoji).
    let n = store
        .outbox_set_reaction(peer, 1.5, ReactionSide::Theirs, "", 3_000)
        .unwrap();
    assert_eq!(n, 1);
    let row = store.outbox_get(id).unwrap().unwrap();
    assert!(row.reaction_theirs_emoji.is_none());
    assert!(row.reaction_theirs_at_ms.is_none());
    assert_eq!(
        row.reaction_mine_emoji.as_deref(),
        Some("🔥"),
        "mine survived"
    );
}

#[test]
fn outbox_set_reaction_no_match_returns_zero() {
    // Not matched by peer OR ts ⇒ 0 affected, not an error.
    let store = Store::open_in_memory().unwrap();
    let peer = [0xBB; ADDRESS_LEN];
    let id = store.outbox_insert(peer, b"hi", 1_000).unwrap();
    // Without set_lxmf_timestamp the column is NULL ≠ 1.5
    assert_eq!(
        store
            .outbox_set_reaction(peer, 1.5, ReactionSide::Mine, "👍", 1)
            .unwrap(),
        0
    );
    store.outbox_set_lxmf_timestamp(id, 1.5).unwrap();
    // Another peer.
    let other = [0xCC; ADDRESS_LEN];
    assert_eq!(
        store
            .outbox_set_reaction(other, 1.5, ReactionSide::Mine, "👍", 1)
            .unwrap(),
        0
    );
    // The target is OK.
    assert_eq!(
        store
            .outbox_set_reaction(peer, 1.5, ReactionSide::Mine, "👍", 1)
            .unwrap(),
        1
    );
}

// ------------------------------------------------------------------
// Unit 12 ('Favorites'): a note to self lives in outbox with status
// `local`. Measured with three arms on ONE scene (one store, one address):
// the 'before' arm — the note as a send; the 'after' arm — the note as `local`;
// the control arm — an ordinary message, which must stay in the
// send queue, otherwise 'after' breaks the product rather than fixing it.
// ------------------------------------------------------------------

/// 'BEFORE' ARM: the only way to 'save to oneself' available today is
/// to send a message to one's own address. The row becomes `pending`,
/// i.e. it goes out on the air at the nearest delivery tick.
#[test]
fn arm_before_note_to_self_goes_into_the_send_queue() {
    let store = Store::open_in_memory().unwrap();
    let me = [0x5A; ADDRESS_LEN];
    store
        .outbox_insert_with_send_id("snd-1", me, b"wire", None, "заметка".as_bytes(), 1000)
        .unwrap();
    let pending = store.outbox_list_pending(2000, 10).unwrap();
    assert_eq!(
        pending.len(),
        1,
        "'before' arm: the note is in the send queue"
    );
    assert_eq!(pending[0].status, Status::Pending);
}

/// 'AFTER' ARM: the same note, the same address — but no queue engine sees it,
/// while it is present in the feed (`outbox_list_lite`).
#[test]
fn arm_after_local_note_is_invisible_to_every_queue_engine() {
    let mut store = Store::open_in_memory().unwrap();
    let me = [0x5A; ADDRESS_LEN];
    store
        .outbox_insert_local_note("note-1", me, "заметка".as_bytes(), 1000)
        .unwrap();

    assert!(
        store.outbox_list_pending(2000, 10).unwrap().is_empty(),
        "the sender must not see the note"
    );
    assert!(
        store.outbox_claim_due(2000, 10).unwrap().is_empty(),
        "claim_due must not see the note"
    );
    assert_eq!(
        store.outbox_resurrect_in_flight(2000).unwrap(),
        0,
        "resurrect must not touch the note"
    );
    assert_eq!(
        store.outbox_revive_for_resend("note-1", 2000).unwrap(),
        None,
        "a manual retry must not resurrect the note"
    );
    assert!(
        !store.outbox_has_unacked(me).unwrap(),
        "the note is not an unconfirmed message"
    );

    let feed = store.outbox_list_lite(10).unwrap();
    assert_eq!(feed.len(), 1, "but it is in the feed");
    assert_eq!(feed[0].status, Status::Local);
    assert_eq!(feed[0].content.as_deref(), Some("заметка".as_bytes()));
}

/// CONTROL ARM: an ordinary message to a neighbour still goes into the
/// queue. Without it, 'nothing in pending' would mean both 'notes are not sent'
/// and 'sending is broken altogether'.
#[test]
fn control_arm_ordinary_message_still_queues() {
    let store = Store::open_in_memory().unwrap();
    store
        .outbox_insert_local_note("note-1", [0x5A; ADDRESS_LEN], "заметка".as_bytes(), 1000)
        .unwrap();
    store
        .outbox_insert_with_send_id(
            "snd-1",
            [0xBB; ADDRESS_LEN],
            b"wire",
            None,
            "письмо".as_bytes(),
            1000,
        )
        .unwrap();
    let pending = store.outbox_list_pending(2000, 10).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].dest_hash, [0xBB; ADDRESS_LEN]);
}

/// Deleting a note cannot wipe out a real message, even if its
/// `send_id` came in foreign: the `status = 'local'` gate is in the DELETE itself.
#[test]
fn delete_local_refuses_a_real_message() {
    let store = Store::open_in_memory().unwrap();
    store
        .outbox_insert_with_send_id(
            "snd-1",
            [0xBB; ADDRESS_LEN],
            b"wire",
            None,
            "письмо".as_bytes(),
            1000,
        )
        .unwrap();
    store
        .outbox_insert_local_note("note-1", [0x5A; ADDRESS_LEN], "заметка".as_bytes(), 1000)
        .unwrap();

    assert!(
        !store.outbox_delete_local("snd-1").unwrap(),
        "foreign send_id"
    );
    assert_eq!(store.outbox_list_lite(10).unwrap().len(), 2);

    assert!(store.outbox_delete_local("note-1").unwrap());
    let left = store.outbox_list_lite(10).unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].send_id.as_deref(), Some("snd-1"));
}

/// TASK-457: a note with a picture or a voice note is a note like any: no
/// queue engine sees it, the feed shows its attachment by size, and its
/// bytes read back by `send_id`, which a real message's id does not open.
#[test]
fn a_note_keeps_its_attachment_and_reads_it_back_by_send_id() {
    let path = std::env::temp_dir().join(format!(
        "min-store-t457-note-{}-{:?}.db",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_file(&path);
    let store = Store::open(&path, Some([0x5D; 32])).unwrap();
    let me = [0x5A; ADDRESS_LEN];
    let photo = vec![0xC3; 4096];
    store
        .outbox_insert_note(NoteInsert {
            send_id: "note-p",
            dest_hash: me,
            content: "чек".as_bytes(),
            now_ms: 1000,
            image_bytes: Some(&photo),
            image_type: Some("webp"),
            ..NoteInsert::default()
        })
        .unwrap();
    store
        .outbox_insert_note(NoteInsert {
            send_id: "note-v",
            dest_hash: me,
            now_ms: 1001,
            file_name: Some(b"voice_1.ogg"),
            file_bytes: Some(b"opus"),
            voice: true,
            ..NoteInsert::default()
        })
        .unwrap();
    store
        .outbox_insert_with_send_id("snd-1", [0xBB; ADDRESS_LEN], b"wire", None, b"x", 1000)
        .unwrap();

    assert_eq!(
        store.outbox_list_pending(2000, 10).unwrap().len(),
        1,
        "only the message"
    );
    let feed = store.outbox_list_lite(10).unwrap();
    let photo_row = feed
        .iter()
        .find(|e| e.send_id.as_deref() == Some("note-p"))
        .unwrap();
    assert_eq!(photo_row.status, Status::Local);
    // The lite feed gives `length(image_bytes)`, the sealed length under a
    // DEK, as for every sent picture: at least the plaintext's.
    assert!(photo_row.image_size.is_some_and(|n| n >= 4096));
    assert_eq!(photo_row.image_type.as_deref(), Some("webp"));
    let voice_row = feed
        .iter()
        .find(|e| e.send_id.as_deref() == Some("note-v"))
        .unwrap();
    assert!(voice_row.voice);
    assert!(voice_row.file_size.is_some_and(|n| n >= 4));

    let got = store.outbox_note_attachment("note-p").unwrap().unwrap();
    assert_eq!(got.image_bytes.as_deref(), Some(photo.as_slice()));
    let got = store.outbox_note_attachment("note-v").unwrap().unwrap();
    assert_eq!(got.file_name.as_deref(), Some(&b"voice_1.ogg"[..]));
    assert_eq!(got.file_bytes.as_deref(), Some(&b"opus"[..]));
    assert!(
        store.outbox_note_attachment("snd-1").unwrap().is_none(),
        "not a note"
    );
    assert!(store.outbox_note_attachment("note-x").unwrap().is_none());

    let stored: Vec<u8> = store
        .conn
        .query_row(
            "SELECT image_bytes FROM outbox WHERE send_id = 'note-p'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        !stored.windows(16).any(|w| w == [0xC3; 16]),
        "the picture is sealed at rest"
    );
    drop(store);
    let _ = std::fs::remove_file(&path);
}

/// The status survives a 'row → row' round trip: if `parse` does not know
/// `local`, reading the feed fails rather than silently losing the note.
#[test]
fn local_status_roundtrips_through_text() {
    assert_eq!(Status::parse(Status::Local.as_str()), Some(Status::Local));
}

// ------------------------------------------------------------------
// `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: the 'awaiting transport' queue.
// ------------------------------------------------------------------

fn awaiting<'a>(send_id: &'a str, dest: [u8; ADDRESS_LEN], body: &'a str) -> OutboxInsertFull<'a> {
    OutboxInsertFull {
        send_id,
        dest_hash: dest,
        payload: &[],
        payload_kind: PayloadKind::Empty,
        title: None,
        content: body.as_bytes(),
        now_ms: 1000,
        expires_at_ms: None,
        reply_to: None,
        reply_quote: None,
        lxmf_timestamp_f64: None,
        image_bytes: None,
        image_type: None,
        file_name: None,
        file_bytes: None,
        file_id: None,
        voice: false,
    }
}

/// No queue engine sees a row without a frame — otherwise the first pass would
/// mark it dead (empty payload), and 'saved' would become
/// 'not delivered'.
#[test]
fn awaiting_transport_row_is_invisible_to_every_queue_engine() {
    let mut store = Store::open_in_memory().unwrap();
    let peer = [0xBB; ADDRESS_LEN];
    store
        .outbox_insert_awaiting_transport(awaiting("snd-off", peer, "письмо в тишину"))
        .unwrap();

    assert!(store.outbox_list_pending(2000, 10).unwrap().is_empty());
    assert!(store.outbox_claim_due(2000, 10).unwrap().is_empty());
    assert_eq!(store.outbox_resurrect_in_flight(2000).unwrap(), 0);
    assert_eq!(
        store.outbox_revive_for_resend("snd-off", 2000).unwrap(),
        None
    );
    assert!(!store.outbox_has_unacked(peer).unwrap());

    let feed = store.outbox_list_lite(10).unwrap();
    assert_eq!(
        feed.len(),
        1,
        "but it is in the feed — otherwise this is a loss"
    );
    assert_eq!(feed[0].status, Status::AwaitingTransport);
    assert_eq!(
        feed[0].content.as_deref(),
        Some("письмо в тишину".as_bytes())
    );
}

/// Startup drain takes rows in the order of writing and removes them from waiting.
#[test]
fn awaiting_transport_rows_are_drained_oldest_first() {
    let store = Store::open_in_memory().unwrap();
    let peer = [0xBB; ADDRESS_LEN];
    let mut first = awaiting("snd-1", peer, "первое");
    first.now_ms = 1000;
    store.outbox_insert_awaiting_transport(first).unwrap();
    let mut second = awaiting("snd-2", peer, "второе");
    second.now_ms = 2000;
    store.outbox_insert_awaiting_transport(second).unwrap();

    let queued = store.outbox_list_awaiting_transport(10).unwrap();
    assert_eq!(queued.len(), 2);
    assert_eq!(queued[0].send_id.as_deref(), Some("snd-1"));
    assert_eq!(queued[1].send_id.as_deref(), Some("snd-2"));

    assert!(store.outbox_drop_awaiting_transport("snd-1").unwrap());
    assert_eq!(store.outbox_list_awaiting_transport(10).unwrap().len(), 1);
}

/// Dropping from the waiting list cannot wipe out a real queue row: the status gate
/// sits in the DELETE itself, as it does for a note.
#[test]
fn drop_awaiting_refuses_a_real_message() {
    let store = Store::open_in_memory().unwrap();
    store
        .outbox_insert_with_send_id(
            "snd-real",
            [0xBB; ADDRESS_LEN],
            b"wire",
            None,
            "письмо".as_bytes(),
            1000,
        )
        .unwrap();
    assert!(!store.outbox_drop_awaiting_transport("snd-real").unwrap());
    assert_eq!(store.outbox_list_lite(10).unwrap().len(), 1);
}

/// A regular insert after the status change is still `pending`: otherwise
/// parameterising the status would have quietly moved the whole send into waiting.
#[test]
fn control_arm_insert_full_still_lands_in_pending() {
    let store = Store::open_in_memory().unwrap();
    store
        .outbox_insert_full(OutboxInsertFull {
            send_id: "snd-ok",
            dest_hash: [0xBB; ADDRESS_LEN],
            payload: b"wire",
            payload_kind: PayloadKind::DataPacket,
            title: None,
            content: "письмо".as_bytes(),
            now_ms: 1000,
            expires_at_ms: None,
            reply_to: None,
            reply_quote: None,
            lxmf_timestamp_f64: None,
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
            file_id: None,
            voice: false,
        })
        .unwrap();
    let pending = store.outbox_list_pending(2000, 10).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].status, Status::Pending);
}

#[test]
fn awaiting_transport_status_roundtrips_through_text() {
    assert_eq!(
        Status::parse(Status::AwaitingTransport.as_str()),
        Some(Status::AwaitingTransport)
    );
}

/// TASK-331 (plan `large-files.md` §8): an attachment over the cap at insert
/// is an error and no row appears; the send path turns it into a failed
/// receipt. It used to drop the attachment silently and send the text alone.
#[test]
fn insert_full_with_oversized_attachment_is_an_error() {
    use crate::{StoreError, MAX_ATTACH_BYTES};
    let store = Store::open_in_memory().unwrap();
    let big = vec![0u8; MAX_ATTACH_BYTES + 1];
    let at_cap = vec![0u8; MAX_ATTACH_BYTES];
    let row =
        |send_id, image: Option<&'static [u8]>, file: Option<&'static [u8]>| OutboxInsertFull {
            send_id,
            dest_hash: [0x5D; ADDRESS_LEN],
            payload: b"bytes",
            payload_kind: PayloadKind::RawLxmf,
            title: None,
            content: b"body",
            now_ms: 1000,
            expires_at_ms: None,
            reply_to: None,
            reply_quote: None,
            lxmf_timestamp_f64: None,
            image_bytes: image,
            image_type: image.map(|_| "png"),
            file_name: file.map(|_| &b"f.bin"[..]),
            file_bytes: file,
            file_id: None,
            voice: false,
        };
    let big: &'static [u8] = big.leak();
    let at_cap: &'static [u8] = at_cap.leak();
    for (what, insert) in [
        ("image", row("sid-img", Some(big), None)),
        ("file", row("sid-file", None, Some(big))),
    ] {
        let err = store.outbox_insert_full(insert).unwrap_err();
        assert!(
            matches!(
                err,
                StoreError::AttachmentTooLarge { size, max }
                    if size == MAX_ATTACH_BYTES + 1 && max == MAX_ATTACH_BYTES
            ),
            "{what}: {err:?}"
        );
    }
    let err = store
        .outbox_insert_awaiting_transport(row("sid-wait", None, Some(big)))
        .unwrap_err();
    assert!(matches!(err, StoreError::AttachmentTooLarge { .. }));
    assert!(store.outbox_list(10).unwrap().is_empty());
    let id = store
        .outbox_insert_full(row("sid-cap", None, Some(at_cap)))
        .unwrap();
    assert_eq!(
        store
            .outbox_get(id)
            .unwrap()
            .unwrap()
            .file_bytes
            .as_deref()
            .map(<[u8]>::len),
        Some(MAX_ATTACH_BYTES)
    );
}

/// TASK-374: "send again" starts the message afresh, so the waiting mark of
/// the dead attempt goes with it. Left in place, `history` would read the
/// revived row as "waiting" from its first second after a restart.
#[test]
fn resend_clears_the_waiting_mark() {
    let store = Store::open_in_memory().unwrap();
    let id = store
        .outbox_insert_with_send_id("snd-w", [0xC1; ADDRESS_LEN], b"p", None, b"hi", 1000)
        .unwrap();
    store.outbox_set_msg_hash(id, &[7; 16]).unwrap();
    store.outbox_promote_to_in_flight_until(id, 31_000).unwrap();
    assert!(store.outbox_mark_waiting_peer(id, 2000).unwrap());
    store.outbox_mark_dead(id, "expired").unwrap();

    assert_eq!(
        store.outbox_revive_for_resend("snd-w", 5000).unwrap(),
        Some(id)
    );
    let row = store.outbox_get(id).unwrap().unwrap();
    assert_eq!(row.status, Status::InFlight);
    assert_eq!(row.waiting_peer_since_ms, None);
}

/// TASK-614: a peer waits once a row to it went unanswered; a row in its
/// first ACK window does not make it one, and a peer is named once.
#[test]
fn waiting_peers_are_those_with_a_backed_off_row() {
    let store = Store::open_in_memory().unwrap();
    let fresh = store.outbox_insert([1; ADDRESS_LEN], b"a", 1000).unwrap();
    let waiting: Vec<i64> = (0..2)
        .map(|_| store.outbox_insert([2; ADDRESS_LEN], b"b", 1000).unwrap())
        .collect();
    for id in waiting.iter().copied().chain([fresh]) {
        store
            .outbox_promote_to_in_flight_until(id, 3_600_000)
            .unwrap();
    }
    assert!(store.outbox_waiting_peers(8).unwrap().is_empty());
    for id in &waiting {
        store.outbox_reschedule_unacked(*id, 3_600_000).unwrap();
    }
    assert_eq!(store.outbox_waiting_peers(8).unwrap(), [[2; ADDRESS_LEN]]);
}

/// TASK-610: a new neighbour pulls the backed-off rows of every peer, and
/// leaves a row whose ACK window is still open where it is.
#[test]
fn redrive_for_a_new_neighbour_takes_backed_off_rows_of_every_peer() {
    let store = Store::open_in_memory().unwrap();
    let fresh = store.outbox_insert([1; ADDRESS_LEN], b"a", 1000).unwrap();
    let waiting: Vec<i64> = [[1; ADDRESS_LEN], [2; ADDRESS_LEN]]
        .into_iter()
        .map(|peer| store.outbox_insert(peer, b"b", 1000).unwrap())
        .collect();
    for id in waiting.iter().copied().chain([fresh]) {
        store
            .outbox_promote_to_in_flight_until(id, 3_600_000)
            .unwrap();
    }
    for id in &waiting {
        store.outbox_reschedule_unacked(*id, 3_600_000).unwrap();
    }

    assert_eq!(store.outbox_redrive_retried_all(50_000).unwrap(), 2);
    let mut due: Vec<i64> = store
        .outbox_due_unacked(50_000, 10)
        .unwrap()
        .iter()
        .map(|row| row.id)
        .collect();
    due.sort_unstable();
    assert_eq!(due, waiting, "the row in its ACK window stays");
    assert_eq!(
        store.outbox_redrive_retried_all(50_000).unwrap(),
        0,
        "nothing is left to pull"
    );
}

/// TASK-858: a delivered row's frame is gone for good. A frame written
/// after the row turned `delivered_*` (a re-encrypt that finished after the
/// ACK) does not come back; the controls, a row still pending and a row
/// stored on a node (its resend with the key locked goes out of the frame),
/// take theirs.
#[test]
fn a_frame_written_after_delivery_does_not_come_back() {
    let store = Store::open_in_memory().unwrap();
    let row = |n: u8| store.outbox_insert([n; ADDRESS_LEN], b"x", 1000).unwrap();
    let (by_packet, by_lxmf, pending, on_node) = (row(1), row(2), row(3), row(4));
    for id in [by_packet, by_lxmf, on_node] {
        assert!(store.outbox_promote_to_in_flight(id).unwrap());
    }
    store
        .outbox_mark_delivered(by_packet, ProofKind::Packet)
        .unwrap();
    store
        .outbox_mark_delivered(by_lxmf, ProofKind::Lxmf)
        .unwrap();
    assert!(store.outbox_mark_stored_on_node(on_node).unwrap());

    for id in [by_packet, by_lxmf, pending, on_node] {
        store
            .outbox_set_retry_frame(id, b"late-frame", 2, &[0xEE; 16])
            .unwrap();
    }
    let frame = |id| store.outbox_retry_frame(id).unwrap().map(|(f, _)| f);
    assert_eq!(
        (frame(by_packet), frame(by_lxmf)),
        (None, None),
        "a delivered row takes no frame"
    );
    assert_eq!(
        frame(pending).as_deref(),
        Some(&b"late-frame"[..]),
        "control: pending"
    );
    assert_eq!(
        frame(on_node).as_deref(),
        Some(&b"late-frame"[..]),
        "control: on a node"
    );
}

/// TASK-922: letters on the node under a key their reader lost go back in
/// flight, and only they: not another peer's, not one past the queue's term,
/// not one already read, not one delivered.
#[test]
fn letters_of_a_lost_key_return_from_the_node() {
    let store = Store::open_in_memory().unwrap();
    let peer = [1; ADDRESS_LEN];
    let on_node = |dest, created_at_ms| {
        let id = store.outbox_insert(dest, b"hi", created_at_ms).unwrap();
        store.outbox_promote_to_in_flight_until(id, 31_000).unwrap();
        store.outbox_reschedule_unacked(id, 32_000).unwrap();
        assert!(store.outbox_mark_stored_on_node(id).unwrap());
        id
    };
    let letter = on_node(peer, 10_000);
    let others = on_node([2; ADDRESS_LEN], 10_000);
    let old = on_node(peer, 1_000);
    let read = on_node(peer, 10_000);
    store.outbox_set_lxmf_timestamp(read, 5.0).unwrap();
    assert_eq!(store.outbox_mark_read_to(peer, 5.0, 11_000).unwrap(), 1);
    let signed = on_node(peer, 10_000);
    store
        .outbox_update_payload(signed, b"signed", PayloadKind::SignedLxmf)
        .unwrap();
    let attempts = |id| store.outbox_get(id).unwrap().unwrap().attempts;
    assert_eq!((attempts(letter), attempts(signed)), (2, 2), "scene");
    let waiting = |since| store.outbox_has_letters_on_node(peer, since).unwrap();
    assert!(waiting(1_000));
    assert!(!waiting(10_000), "past the term");

    assert_eq!(
        store.outbox_return_from_node(peer, 1_000, 50_000).unwrap(),
        2
    );

    for (id, want) in [
        (letter, Status::InFlight),
        (signed, Status::InFlight),
        (others, Status::StoredOnNode),
        (old, Status::StoredOnNode),
        (read, Status::StoredOnNode),
    ] {
        assert_eq!(store.outbox_get(id).unwrap().unwrap().status, want);
    }
    assert_eq!((attempts(letter), attempts(signed)), (1, 2));
    assert!(!waiting(1_000), "none left but the old and the read");
    let due: Vec<i64> = store
        .outbox_due_unacked(50_000, 10)
        .unwrap()
        .iter()
        .map(|row| row.id)
        .collect();
    assert_eq!(due, [letter, signed], "due at once");
}
