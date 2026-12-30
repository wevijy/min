// SPDX-License-Identifier: Apache-2.0
use super::*;
use min_identity::PrivateIdentity;

const DEST: [u8; DESTINATION_LEN] = [0x42; DESTINATION_LEN];

fn sample() -> FileRef {
    FileRef::new(
        [0x11; FILE_REF_ID_LEN],
        [0x22; FILE_REF_KEY_LEN],
        [0x33; FILE_REF_HASH_LEN],
        1_000_000_007,
        "report.pdf",
        "application/pdf",
    )
    .unwrap()
}

/// A signed wire whose payload `args` names freely: the mixes `Attach`
/// cannot build, as a foreign or broken sender could.
fn hand_built(alice: &PrivateIdentity, args: EncodePayloadArgs) -> Vec<u8> {
    assemble_signed_wire(alice, DEST, &encode_payload(args))
}

#[test]
fn the_layout_is_the_one_the_doc_names() {
    let value = sample().encode();
    let mut want = vec![FILE_REF_VER];
    want.extend_from_slice(&[0x11; FILE_REF_ID_LEN]);
    want.extend_from_slice(&[0x22; FILE_REF_KEY_LEN]);
    want.extend_from_slice(&[0x33; FILE_REF_HASH_LEN]);
    want.extend_from_slice(&1_000_000_007u64.to_be_bytes());
    want.extend_from_slice(&FILE_REF_CHUNK_LEN.to_be_bytes());
    want.push(10);
    want.extend_from_slice(b"report.pdf");
    want.push(15);
    want.extend_from_slice(b"application/pdf");
    assert_eq!(value, want);
    assert_eq!(FileRef::decode(&value), Some(sample()));
}

#[test]
fn the_longest_value_is_the_cap() {
    let longest = FileRef::new(
        [0; FILE_REF_ID_LEN],
        [0; FILE_REF_KEY_LEN],
        [0; FILE_REF_HASH_LEN],
        MAX_FILE_REF_SIZE,
        &"n".repeat(MAX_FILE_REF_NAME_BYTES),
        &format!("a/{}", "b".repeat(MAX_FILE_REF_MIME_BYTES - 2)),
    )
    .unwrap()
    .with_preview(FilePreview::new(
        u32::MAX,
        vec![7; MAX_FILE_REF_PREVIEW_BYTES],
    ))
    .with_holder(Some(HOLDER));
    let value = longest.encode();
    assert_eq!(value.len() as u64, MAX_FILE_REF_BYTES);
    assert_eq!(FileRef::decode(&value), Some(longest));
}

#[test]
fn bad_names_mimes_and_sizes_are_refused_by_name() {
    let with = |name: &str, mime: &str, size: u64| {
        FileRef::new([0; 32], [0; 32], [0; 32], size, name, mime)
    };
    let mut refused = 0;
    for name in [
        "",
        &"n".repeat(MAX_FILE_REF_NAME_BYTES + 1),
        "a/b",
        "a\\b",
        "a\nb",
        "a\0b",
    ] {
        assert_eq!(with(name, "a/b", 1), Err(FileRefError::Name), "{name:?}");
        refused += 1;
    }
    for mime in [
        "",
        "text",
        "text/",
        "/plain",
        "text/pl ain",
        "текст/plain",
        &format!("a/{}", "b".repeat(MAX_FILE_REF_MIME_BYTES - 1)),
    ] {
        assert_eq!(with("f", mime, 1), Err(FileRefError::Mime), "{mime:?}");
        refused += 1;
    }
    assert_eq!(
        with("f", "a/b", MAX_FILE_REF_SIZE + 1),
        Err(FileRefError::Size(MAX_FILE_REF_SIZE + 1))
    );
    refused += 1;
    assert_eq!(refused, 14, "execution note: every case ran");
    assert!(with("отчёт 2026.pdf", "a/b", 0).is_ok(), "UTF-8 names pass");
}

#[test]
fn every_truncation_and_any_trailing_byte_is_refused() {
    let value = sample().encode();
    for len in 0..value.len() {
        assert_eq!(FileRef::decode(&value[..len]), None, "cut at {len}");
    }
    let mut longer = value.clone();
    longer.push(0);
    assert_eq!(FileRef::decode(&longer), None);
}

#[test]
fn another_version_chunk_length_or_non_utf8_name_is_refused() {
    let value = sample().encode();
    let mut ver = value.clone();
    ver[0] = FILE_REF_VER_FLAGS + 1;
    assert_eq!(FileRef::decode(&ver), None);
    let mut no_preview = value.clone();
    no_preview[0] = FILE_REF_VER_PREVIEW;
    assert_eq!(
        FileRef::decode(&no_preview),
        None,
        "version 2 needs its preview"
    );

    let chunk_at = 1 + FILE_REF_ID_LEN + FILE_REF_KEY_LEN + FILE_REF_HASH_LEN + 8;
    let mut chunk = value.clone();
    chunk[chunk_at..chunk_at + 4].copy_from_slice(&(FILE_REF_CHUNK_LEN / 2).to_be_bytes());
    assert_eq!(FileRef::decode(&chunk), None);

    let mut name = value.clone();
    name[chunk_at + 5] = 0xFF;
    assert_eq!(FileRef::decode(&name), None);
}

fn with_preview() -> FileRef {
    sample().with_preview(FilePreview::new(61_500, vec![0x5A; 900]))
}

#[test]
fn a_preview_makes_version_2_and_a_bare_reference_stays_version_1() {
    let bare = sample().encode();
    let value = with_preview().encode();
    let mut want = bare.clone();
    want[0] = FILE_REF_VER_PREVIEW;
    want.extend_from_slice(&61_500u32.to_be_bytes());
    want.extend_from_slice(&900u16.to_be_bytes());
    want.extend_from_slice(&[0x5A; 900]);
    assert_eq!(value, want);
    assert_eq!(bare[0], FILE_REF_VER);
    let back = FileRef::decode(&value).unwrap();
    assert_eq!(back, with_preview());
    let preview = back.preview().unwrap();
    assert_eq!(
        (preview.duration_ms(), preview.image().len()),
        (61_500, 900)
    );
    assert_eq!(FileRef::decode(&bare).unwrap().preview(), None);
}

#[test]
fn a_preview_cut_short_too_long_or_empty_is_refused() {
    let value = with_preview().encode();
    for len in 0..value.len() {
        assert_eq!(FileRef::decode(&value[..len]), None, "cut at {len}");
    }
    let mut longer = value.clone();
    longer.push(0);
    assert_eq!(FileRef::decode(&longer), None);

    let tail = |duration_ms: u32, image: &[u8]| {
        let mut v = sample().encode();
        v[0] = FILE_REF_VER_PREVIEW;
        v.extend_from_slice(&duration_ms.to_be_bytes());
        v.extend_from_slice(&(image.len() as u16).to_be_bytes());
        v.extend_from_slice(image);
        v
    };
    assert_eq!(FileRef::decode(&tail(0, &[])), None, "an empty preview");
    let over = vec![1; MAX_FILE_REF_PREVIEW_BYTES + 1];
    assert_eq!(
        FileRef::decode(&tail(1, &over)),
        None,
        "an image over the cap"
    );
    assert!(FileRef::decode(&tail(1, &[])).is_some(), "a length alone");
    assert!(FileRef::decode(&tail(0, &[1])).is_some(), "an image alone");

    assert_eq!(FilePreview::new(0, Vec::new()), None);
    assert_eq!(FilePreview::new(1, over), None);
}

#[test]
fn debug_does_not_print_the_preview_image() {
    let printed = format!("{:?}", with_preview());
    assert!(printed.contains("image_len: 900"), "{printed}");
    assert!(!printed.contains("90, 90"), "image bytes leaked: {printed}");
}

#[test]
fn a_preview_goes_through_a_signed_message_and_back() {
    let alice = PrivateIdentity::generate();
    let sent = with_preview();
    let wire = build_with_attach(
        &alice,
        DEST,
        1.0,
        b"",
        None,
        None,
        None,
        Attach::Reference(&sent),
    );
    let parsed = parse(&wire).unwrap();
    verify(&parsed, &alice.public(), &wire).unwrap();
    assert_eq!(parsed.file_ref, Some(sent));
}

#[test]
fn debug_does_not_print_the_key() {
    let printed = format!("{:?}", sample());
    assert!(printed.contains("<redacted>"), "{printed}");
    assert!(!printed.contains("34, 34"), "key bytes leaked: {printed}");
}

#[test]
fn a_reference_goes_through_a_signed_message_and_back() {
    let alice = PrivateIdentity::generate();
    let sent = sample();
    let wire = build_with_attach(
        &alice,
        DEST,
        1.0,
        b"see attached",
        None,
        None,
        None,
        Attach::Reference(&sent),
    );
    let parsed = parse(&wire).unwrap();
    verify(&parsed, &alice.public(), &wire).unwrap();
    assert_eq!(parsed.file_ref, Some(sent));
    assert_eq!(parsed.content, b"see attached");
    assert!(parsed.files.is_empty() && parsed.image.is_none() && !parsed.voice);
    assert_eq!(parsed.attachments_dropped, 0);
}

#[test]
fn the_reference_is_under_the_signature() {
    let alice = PrivateIdentity::generate();
    let wire = build_with_attach(
        &alice,
        DEST,
        1.0,
        b"",
        None,
        None,
        None,
        Attach::Reference(&sample()),
    );
    let value = sample().encode();
    let at = wire
        .windows(value.len())
        .position(|w| w == value)
        .expect("the value is on the wire");
    let mut forged = wire.clone();
    forged[at + 1] ^= 1; // first byte of `file_id`
    let parsed = parse(&forged).unwrap();
    assert_ne!(
        parsed.file_ref,
        Some(sample()),
        "the flip reached the field"
    );
    assert!(verify(&parsed, &alice.public(), &forged).is_err());
}

#[test]
fn a_voice_note_goes_through_with_its_marker() {
    let alice = PrivateIdentity::generate();
    let note = ("voice_1.m4a".to_string(), vec![9u8; 300]);
    let wire = build_with_attach(
        &alice,
        DEST,
        1.0,
        b"",
        None,
        None,
        None,
        Attach::Voice(&note),
    );
    let parsed = parse(&wire).unwrap();
    verify(&parsed, &alice.public(), &wire).unwrap();
    assert!(parsed.voice);
    assert_eq!(parsed.files, vec![note]);
    assert!(parsed.file_ref.is_none());
}

/// The kind is stated, not guessed: the same `.m4a` sent as a file is a file.
#[test]
fn an_m4a_sent_as_a_file_is_not_voice() {
    let alice = PrivateIdentity::generate();
    let files = [("voice_1.m4a".to_string(), vec![9u8; 300])];
    let wire = build_with_attach(
        &alice,
        DEST,
        1.0,
        b"",
        None,
        None,
        None,
        Attach::Inline {
            image: None,
            files: &files,
        },
    );
    let parsed = parse(&wire).unwrap();
    assert!(!parsed.voice);
    assert_eq!(parsed.files.len(), 1);
}

#[test]
fn a_text_message_is_byte_identical_to_the_plain_builder() {
    let alice = PrivateIdentity::generate();
    let inline = build_with_attach(
        &alice,
        DEST,
        1.5,
        b"hi",
        Some(60),
        Some("q"),
        None,
        Attach::Inline {
            image: None,
            files: &[],
        },
    );
    let plain = build_with_fields(&alice, DEST, 1.5, b"hi", Some(60), Some("q"));
    assert_eq!(inline, plain);
}

/// Negative: a reference where inline was expected. A reference beside an
/// inline file, an image or a voice marker is refused together with them,
/// and every refused attachment is counted.
#[test]
fn a_reference_beside_inline_content_refuses_all_of_it() {
    let alice = PrivateIdentity::generate();
    let value = sample().encode();
    let files = [("a.bin".to_string(), vec![1u8; 10])];
    let cases: [(&str, EncodePayloadArgs, u32); 3] = [
        (
            "reference + file",
            EncodePayloadArgs {
                files: &files,
                file_ref: Some(&value),
                ..Default::default()
            },
            2,
        ),
        (
            "reference + image",
            EncodePayloadArgs {
                image: Some(("png", &[1, 2, 3])),
                file_ref: Some(&value),
                ..Default::default()
            },
            2,
        ),
        (
            "reference + voice marker",
            EncodePayloadArgs {
                file_ref: Some(&value),
                voice: true,
                ..Default::default()
            },
            1,
        ),
    ];
    let mut ran = 0;
    for (what, args, dropped) in cases {
        let parsed = parse(&hand_built(&alice, args)).unwrap();
        assert!(parsed.file_ref.is_none(), "{what}: reference kept");
        assert!(
            parsed.files.is_empty() && parsed.image.is_none(),
            "{what}: inline kept"
        );
        assert!(!parsed.voice, "{what}: voice kept");
        assert_eq!(parsed.attachments_dropped, dropped, "{what}");
        ran += 1;
    }
    assert_eq!(ran, 3, "execution note: every mix ran");
}

/// Negative, the reverse: a voice marker where its one inline entry is not.
/// The marker is ignored and what did arrive stays what it is.
#[test]
fn a_voice_marker_without_exactly_one_file_is_ignored() {
    let alice = PrivateIdentity::generate();
    let two = [
        ("a.m4a".to_string(), vec![1u8; 4]),
        ("b.m4a".to_string(), vec![2u8; 4]),
    ];
    let one = [("a.m4a".to_string(), vec![1u8; 4])];
    let cases: [(&str, EncodePayloadArgs, usize); 3] = [
        (
            "marker alone",
            EncodePayloadArgs {
                voice: true,
                ..Default::default()
            },
            0,
        ),
        (
            "marker + two files",
            EncodePayloadArgs {
                files: &two,
                voice: true,
                ..Default::default()
            },
            2,
        ),
        (
            "marker + file + image",
            EncodePayloadArgs {
                files: &one,
                image: Some(("png", &[1])),
                voice: true,
                ..Default::default()
            },
            1,
        ),
    ];
    for (what, args, files) in cases {
        let parsed = parse(&hand_built(&alice, args)).unwrap();
        assert!(!parsed.voice, "{what}");
        assert_eq!(parsed.files.len(), files, "{what}");
        assert_eq!(parsed.attachments_dropped, 0, "{what}");
    }
}

#[test]
fn an_undecodable_reference_is_a_counted_loss() {
    let alice = PrivateIdentity::generate();
    let mut value = sample().encode();
    value[0] = FILE_REF_VER + 1;
    let parsed = parse(&hand_built(
        &alice,
        EncodePayloadArgs {
            content: b"x",
            file_ref: Some(&value),
            ..Default::default()
        },
    ))
    .unwrap();
    assert!(parsed.file_ref.is_none());
    assert_eq!(parsed.attachments_dropped, 1);
    assert_eq!(parsed.content, b"x", "the message itself still arrives");
}

const NODE: [u8; DESTINATION_LEN] = [0x77; DESTINATION_LEN];
const PULL_KEY: [u8; FILE_REF_PULL_KEY_LEN] = [0x78; FILE_REF_PULL_KEY_LEN];
const HOLDER: FileHolder = FileHolder {
    node: NODE,
    pull_key: PULL_KEY,
};

#[test]
fn a_holder_makes_version_4_with_its_flags_address_and_key_last() {
    let bare = sample().encode();
    let held = sample().with_holder(Some(HOLDER));
    let mut want = bare.clone();
    want[0] = FILE_REF_VER_FLAGS;
    want.push(FLAG_HOLDER);
    want.extend_from_slice(&NODE);
    want.extend_from_slice(&PULL_KEY);
    assert_eq!(held.encode(), want);
    assert_eq!(FileRef::decode(&want), Some(held.clone()));
    assert_eq!(FileRef::decode(&want).unwrap().holder(), Some(&HOLDER));

    let both = with_preview().with_holder(Some(HOLDER));
    let mut want = bare;
    want[0] = FILE_REF_VER_FLAGS;
    want.push(FLAG_HOLDER | FLAG_PREVIEW);
    want.extend_from_slice(&61_500u32.to_be_bytes());
    want.extend_from_slice(&900u16.to_be_bytes());
    want.extend_from_slice(&[0x5A; 900]);
    want.extend_from_slice(&NODE);
    want.extend_from_slice(&PULL_KEY);
    assert_eq!(both.encode(), want);
    assert_eq!(FileRef::decode(&want), Some(both));
    assert_eq!(
        FileRef::decode(&with_preview().encode()).unwrap().holder(),
        None
    );
}

#[test]
fn version_4_flags_without_a_holder_or_with_a_stray_bit_are_refused() {
    let held = sample().with_holder(Some(HOLDER)).encode();
    let flags_at = held.len() - DESTINATION_LEN - FILE_REF_PULL_KEY_LEN - 1;
    let mut refused = 0;
    for flags in [0, FLAG_PREVIEW, FLAG_HOLDER | 0x04, FLAG_HOLDER | 0x80] {
        let mut value = held.clone();
        value[flags_at] = flags;
        assert_eq!(FileRef::decode(&value), None, "flags {flags:#04x}");
        refused += 1;
    }
    assert_eq!(refused, 4, "execution note: every case ran");
    for len in 0..held.len() {
        assert_eq!(FileRef::decode(&held[..len]), None, "cut at {len}");
    }
    let mut longer = held.clone();
    longer.push(0);
    assert_eq!(FileRef::decode(&longer), None);
    // Version 3 ended with the node's address and named no key.
    let mut keyless = held;
    keyless[0] = 3;
    keyless.truncate(keyless.len() - FILE_REF_PULL_KEY_LEN);
    assert_eq!(FileRef::decode(&keyless), None, "version 3");
}

/// TASK-935: neither key of a reference gets into a log line.
#[test]
fn the_keys_stay_out_of_debug() {
    let shown = format!("{:?}", sample().with_holder(Some(HOLDER)));
    assert!(shown.contains("FileHolder"), "control: {shown}");
    for key in [0x22u8, PULL_KEY[0]] {
        let bytes = format!("{key}, {key}, {key}");
        assert!(!shown.contains(&bytes), "{key:#x} in {shown}");
    }
}

#[test]
fn a_holder_goes_through_a_signed_message_and_back() {
    let alice = PrivateIdentity::generate();
    let sent = with_preview().with_holder(Some(HOLDER));
    let wire = build_with_attach(
        &alice,
        DEST,
        1.0,
        b"",
        None,
        None,
        None,
        Attach::Reference(&sent),
    );
    let parsed = parse(&wire).unwrap();
    verify(&parsed, &alice.public(), &wire).unwrap();
    assert_eq!(parsed.file_ref, Some(sent));
}

/// TASK-587 item 10: a bidi override in a name shows `photo\u{202E}kpa.jpg`
/// as `photojpg.apk` and the other way round; the name check refuses only
/// `Cc` controls, and U+202E is `Cf`.
#[test]
fn a_name_with_a_bidi_control_is_refused() {
    let with = |name: &str| FileRef::new([0; 32], [0; 32], [0; 32], 1, name, "image/jpeg");
    assert!(with("photo.jpg").is_ok(), "control");
    for name in ["photo\u{202E}gpj.apk", "a\u{2066}b", "a\u{200F}b"] {
        assert_eq!(with(name), Err(FileRefError::Name), "{name:?}");
    }
}
