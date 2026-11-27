// SPDX-License-Identifier: Apache-2.0
use super::*;

/// `LINK-PQ-UPGRADE`: v1 and separate budgets by default; an empty list
/// is "off"; a version the bitmask cannot carry is dropped, not a panic.
#[test]
fn link_pq_section_defaults_and_bounds() {
    use min_ratchet::link_upgrade::{VersionSet, LINK_PQ_UPGRADE_V1};
    let cfg: Config = toml::from_str("").unwrap();
    assert_eq!(
        cfg.link_pq.versions(),
        VersionSet::EMPTY.with(LINK_PQ_UPGRADE_V1)
    );
    assert!(cfg.link_pq.separate_peer_budget);

    let off: Config = toml::from_str("[link_pq]\naccepted_versions = []").unwrap();
    assert_eq!(off.link_pq.versions(), VersionSet::EMPTY);

    let odd: Config =
        toml::from_str("[link_pq]\naccepted_versions = [0, 2, 9]\nseparate_peer_budget = false")
            .unwrap();
    assert_eq!(odd.link_pq.versions(), VersionSet::EMPTY.with(2));
    assert!(!odd.link_pq.separate_peer_budget);
}

#[test]
fn empty_string_yields_defaults() {
    let cfg: Config = toml::from_str("").unwrap();
    assert_eq!(cfg.transport.mode, TransportMode::Off);
    assert_eq!(
        cfg.announce.self_interval_secs,
        DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS
    );
    assert!((cfg.announce.rate_cap_percent - 2.0).abs() < 1e-6);
    assert_eq!(cfg.announce.capacity_bps, DEFAULT_ANNOUNCE_CAPACITY_BPS);
    assert_eq!(cfg.announce.window_secs, DEFAULT_ANNOUNCE_WINDOW_SECS);
    assert_eq!(cfg.path.ttl_secs, DEFAULT_PATH_TTL_SECS);
    assert_eq!(
        cfg.pathfinder.request_timeout_secs,
        DEFAULT_PATHFINDER_REQUEST_TIMEOUT_SECS
    );
    assert_eq!(cfg.pathfinder.retries, DEFAULT_PATHFINDER_RETRIES);
    assert_eq!(
        cfg.outbox.tick_interval_secs,
        DEFAULT_OUTBOX_TICK_INTERVAL_SECS
    );
    assert!(!cfg.propagation.enabled);
    // PKT-F10b: default `true` — an unprotected queue fills up for free.
    assert!(cfg.propagation.enforce_stamps);
    assert_eq!(cfg.propagation.stamp_cost, DEFAULT_STAMP_COST);
    assert_eq!(cfg.propagation.upload_auth, UploadAuth::Stamp);
    assert_eq!(cfg.propagation.max_queue_bytes, DEFAULT_MAX_QUEUE_BYTES);
    assert!(cfg.propagation.allow_unstamped_from.is_empty());
    assert!(cfg.propagation.node_dest_hex.is_none());
    assert!(cfg.propagation.node_dest().is_none());
    assert!(cfg.interface.is_empty());
}

/// `PKT-F10b` removed the tombstone set by `PKT-F10`: then `true` broke
/// loading, because it promised a check that did not exist. Now
/// the check exists (PoW over the envelope bytes), and the flag must be enabled.
#[test]
fn enforce_stamps_true_is_accepted_again() {
    let cfg: Config =
        toml::from_str("[propagation]\nenforce_stamps = true\nstamp_cost = 9").unwrap();
    assert!(cfg.propagation.enforce_stamps);
    assert_eq!(cfg.propagation.stamp_cost, 9);

    // `false` remains valid: a node without anti-spam is a deliberate choice
    // of the operator, not a forgotten setting.
    let ok: Config = toml::from_str("[propagation]\nenforce_stamps = false").unwrap();
    assert!(!ok.propagation.enforce_stamps);
}

/// The client half: what we pay for the upload with. The value is read in lowercase
/// (`serde(rename_all = "lowercase")`), garbage breaks loading: silently
/// falling back to the default would silently change the privacy model.
#[test]
fn upload_auth_parses_both_arms_and_rejects_garbage() {
    let s: Config = toml::from_str(r#"propagation.upload_auth = "stamp""#).unwrap();
    assert_eq!(s.propagation.upload_auth, UploadAuth::Stamp);
    let i: Config = toml::from_str(r#"propagation.upload_auth = "identify""#).unwrap();
    assert_eq!(i.propagation.upload_auth, UploadAuth::Identify);
    assert!(toml::from_str::<Config>(r#"propagation.upload_auth = "none""#).is_err());
}

/// The list of admitted entries is parsed into key-core hashes; an unreadable entry
/// is discarded rather than breaking the config, but also does not turn into "an empty
/// list = admit everyone".
#[test]
fn allow_unstamped_from_drops_unreadable_entries() {
    let good = hex::encode([0xAB; ADDRESS_LEN]);
    let cfg: Config = toml::from_str(&format!(
        "propagation.allow_unstamped_from = [\"{good}\", \"zz\", \"0123\"]"
    ))
    .unwrap();
    let parsed = cfg.propagation.allow_unstamped_hashes();
    assert_eq!(parsed, vec![[0xAB; ADDRESS_LEN]]);
}

/// `PROP-PEER-SYNC-ABSENT`, layer 1. Before the fix `PropagationConfig` sits
/// under `deny_unknown_fields`, so the operator's peer list is not merely
/// ignored: it breaks the config parse ENTIRELY, that is, a node with such
/// a config does not start at all.
#[test]
fn propagation_peers_list_parses() {
    let a = "ab".repeat(ADDRESS_LEN);
    let b = "cd".repeat(ADDRESS_LEN);
    let parsed = toml::from_str::<Config>(&format!("[propagation]\npeers = [\"{a}\", \"{b}\"]\n"));
    assert!(
        parsed.is_ok(),
        "config did not accept propagation.peers: {:?}",
        parsed.err()
    );
    let cfg = parsed.unwrap();
    assert_eq!(
        cfg.propagation.peer_hashes(),
        vec![[0xAB; ADDRESS_LEN], [0xCD; ADDRESS_LEN]],
        "the operator's list order must be preserved"
    );
}

/// An unreadable entry is discarded individually, rather than breaking the section and
/// turning the list into an empty one: an operator with one line with
/// a typo must lose exactly that one.
#[test]
fn propagation_peers_drop_unreadable_entries() {
    let good = hex::encode([0xAB; ADDRESS_LEN]);
    let cfg: Config = toml::from_str(&format!(
        "propagation.peers = [\"{good}\", \"zz\", \"0123\"]"
    ))
    .unwrap();
    assert_eq!(
        cfg.propagation.peers.len(),
        3,
        "the raw list is not filtered"
    );
    assert_eq!(cfg.propagation.peer_hashes(), vec![[0xAB; ADDRESS_LEN]]);
}

/// Default: an empty list: peering is off until the operator names the neighbours
/// by name. There is no automatic collection that could fill the list by itself.
#[test]
fn propagation_peers_default_is_empty() {
    let cfg: Config = toml::from_str("").unwrap();
    assert!(cfg.propagation.peers.is_empty());
    assert!(cfg.propagation.peer_hashes().is_empty());
}

#[test]
fn outbox_section_parses() {
    let cfg: Config = toml::from_str(r#"outbox.tick_interval_secs = 1"#).unwrap();
    assert_eq!(cfg.outbox.tick_interval_secs, 1);
    // other sections — defaults
    assert_eq!(cfg.pathfinder.retries, DEFAULT_PATHFINDER_RETRIES);
}

#[test]
fn propagation_section_parses() {
    let cfg: Config =
        toml::from_str("[propagation]\nenabled = true\nenforce_stamps = false").unwrap();
    assert!(cfg.propagation.enabled);
    assert!(!cfg.propagation.enforce_stamps);
    // partial: only enabled → enforce_stamps defaults to true (PKT-F10b)
    let p: Config = toml::from_str(r#"propagation.enabled = true"#).unwrap();
    assert!(p.propagation.enabled);
    assert!(p.propagation.enforce_stamps);

    // node_dest_hex: valid hex → Some(address).
    let nd: Config = toml::from_str(
        r#"propagation.node_dest_hex = "0123456789abcdef0123456789abcdef0123456789abcdef""#,
    )
    .unwrap();
    assert_eq!(
        nd.propagation.node_dest(),
        Some([
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef
        ])
    );
    // invalid hex / wrong length → None (the client simply does not push).
    let bad: Config = toml::from_str(r#"propagation.node_dest_hex = "zz""#).unwrap();
    assert!(bad.propagation.node_dest().is_none());
    let short: Config = toml::from_str(r#"propagation.node_dest_hex = "0123""#).unwrap();
    assert!(short.propagation.node_dest().is_none());
}

#[test]
fn pathfinder_section_parses() {
    let cfg: Config = toml::from_str(
        r#"
            [pathfinder]
            request_timeout_secs = 2
            retry_grace_secs = 0
            retry_jitter_ms = 0
            retries = 0
        "#,
    )
    .unwrap();
    assert_eq!(cfg.pathfinder.request_timeout_secs, 2);
    assert_eq!(cfg.pathfinder.retry_grace_secs, 0);
    assert_eq!(cfg.pathfinder.retry_jitter_ms, 0);
    assert_eq!(cfg.pathfinder.retries, 0);
}

#[test]
fn pathfinder_partial_keeps_other_defaults() {
    let cfg: Config = toml::from_str(r#"pathfinder.request_timeout_secs = 30"#).unwrap();
    assert_eq!(cfg.pathfinder.request_timeout_secs, 30);
    assert_eq!(cfg.pathfinder.retries, DEFAULT_PATHFINDER_RETRIES);
}

#[test]
fn full_example_parses() {
    let toml_text = r#"
            [transport]
            mode = "on"

            [announce]
            self_interval_secs = 60
            rate_cap_percent = 5.0

            [path]
            ttl_secs = 3600

            [interface.wlan0]
            mode = "full"
        "#;
    let cfg: Config = toml::from_str(toml_text).unwrap();
    assert_eq!(cfg.transport.mode, TransportMode::On);
    assert_eq!(cfg.announce.self_interval_secs, 60);
    assert!((cfg.announce.rate_cap_percent - 5.0).abs() < 1e-6);
    assert_eq!(cfg.path.ttl_secs, 3600);
    let wlan0 = cfg.interface.get("wlan0").expect("wlan0 section");
    assert_eq!(wlan0.mode, InterfaceMode::Full);
}

/// Cross-language contract: `config.toml` on Android is written by Kotlin
/// (`NodeConfig.toml`), and this parser reads it. The EXACT text is frozen here,
/// that the writer emits; otherwise a format change on one side silently
/// moves the setting to the default, and only the user sees it on the
/// device. The mirror pin is `NodeConfigTest.toml_matches_rust_contract`;
/// a divergence turns exactly that one red.
#[test]
fn android_writer_toml_parses() {
    let relay_only = "[transport]\nmode = \"on\"\n";
    let cfg: Config = toml::from_str(relay_only).unwrap();
    assert_eq!(cfg.transport.mode, TransportMode::On);

    let both = "[propagation]\nnode_dest_hex = \"aabb\"\n\n[transport]\nmode = \"on\"\n";
    let cfg: Config = toml::from_str(both).unwrap();
    assert_eq!(cfg.transport.mode, TransportMode::On);
    assert_eq!(cfg.propagation.node_dest_hex.as_deref(), Some("aabb"));

    // A disabled relay = absence of the section (the writer does not write it), not
    // `mode = "off"`: an empty file must mean exactly the defaults.
    let cfg: Config = toml::from_str("").unwrap();
    assert_eq!(cfg.transport.mode, TransportMode::Off);
}

/// TASK-174: the retired `auto` spelling is refused, not read as `on`.
#[test]
fn transport_mode_auto_is_refused() {
    let explicit: Config = toml::from_str(r#"transport.mode = "on""#).unwrap();
    assert_eq!(explicit.transport.mode, TransportMode::On, "control");
    assert!(toml::from_str::<Config>(r#"transport.mode = "auto""#).is_err());
}

#[test]
fn ble_power_mode_default_is_balanced() {
    let cfg = Config::default();
    assert_eq!(cfg.ble.power_mode, BlePowerMode::Balanced);
    assert_eq!(cfg.ble.power_mode.as_str(), "balanced");
}

#[test]
fn ble_power_mode_parses_and_rejects_unknown() {
    let cfg: Config = toml::from_str(r#"ble.power_mode = "saver""#).unwrap();
    assert_eq!(cfg.ble.power_mode, BlePowerMode::Saver);
    assert_eq!(cfg.ble.power_mode.as_str(), "saver");
    let agg: Config = toml::from_str(r#"ble.power_mode = "aggressive""#).unwrap();
    assert_eq!(agg.ble.power_mode, BlePowerMode::Aggressive);
    assert!(toml::from_str::<Config>(r#"ble.power_mode = "turbo""#).is_err());
}

#[test]
fn unknown_transport_mode_rejected() {
    let err = toml::from_str::<Config>(r#"transport.mode = "always""#).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("always") || msg.to_lowercase().contains("unknown"),
        "unhelpful error: {msg}"
    );
}

#[test]
fn power_config_default_is_no_battery_and_five_minutes() {
    let cfg = Config::default();
    assert_eq!(cfg.power.platform, crate::power::Platform::NoBattery);
    assert_eq!(cfg.power.stale_after_mins, DEFAULT_POWER_STALE_AFTER_MINS);
}

#[test]
fn power_stale_after_mins_parses() {
    let cfg: Config = toml::from_str(r#"power.stale_after_mins = 10"#).unwrap();
    assert_eq!(cfg.power.stale_after_mins, 10);
    assert_eq!(cfg.power.platform, crate::power::Platform::NoBattery);
}

/// `platform` is `#[serde(skip)]` — a `config.toml` cannot claim a
/// battery source that isn't there. `deny_unknown_fields` rejects the
/// attempt outright rather than silently ignoring it.
#[test]
fn power_platform_is_not_settable_from_toml() {
    let err = toml::from_str::<Config>(r#"power.platform = "has_battery""#).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.to_lowercase().contains("unknown") || msg.contains("platform"),
        "unhelpful error: {msg}"
    );
}

#[test]
fn unknown_interface_mode_rejected_l0() {
    // L0 deferral: for now ONLY "full" is supported. Any other value is
    // a parse error, so that the user sees that the feature is not implemented.
    let err = toml::from_str::<Config>(
        r#"[interface.x]
mode = "roaming""#,
    )
    .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("roaming") || msg.to_lowercase().contains("unknown"),
        "unhelpful error: {msg}"
    );
}

#[test]
fn unknown_section_rejected() {
    // deny_unknown_fields catches a typo in a section name.
    let err = toml::from_str::<Config>(
        r#"
            [transprt]
            mode = "off"
        "#,
    )
    .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("transprt") || msg.to_lowercase().contains("unknown"));
}

#[test]
fn multiple_interface_sections() {
    let toml_text = r#"
            [interface.wlan0]
            mode = "full"

            [interface.eth0]
            mode = "full"
        "#;
    let cfg: Config = toml::from_str(toml_text).unwrap();
    assert_eq!(cfg.interface.len(), 2);
}

#[test]
fn ifac_fields_parse() {
    let cfg: Config = toml::from_str(
        r#"[interface.seg]
mode = "full"
network_name = "testnet"
passphrase = "secret"
ifac_size = 64"#,
    )
    .unwrap();
    let seg = cfg.interface.get("seg").expect("seg section");
    assert_eq!(seg.network_name.as_deref(), Some("testnet"));
    assert_eq!(seg.passphrase.as_deref(), Some("secret"));
    assert!(seg.ifac_enabled());
    assert_eq!(seg.ifac_size_bytes(), 8); // 64 bits / 8
}

#[test]
fn ifac_absent_defaults_tcp16() {
    // Only mode → IFAC is off, size = TCP DEFAULT_IFAC_SIZE (16 bytes).
    let cfg: Config = toml::from_str(
        r#"[interface.x]
mode = "full""#,
    )
    .unwrap();
    let x = cfg.interface.get("x").unwrap();
    assert_eq!(x.network_name, None);
    assert_eq!(x.passphrase, None);
    assert!(!x.ifac_enabled());
    assert_eq!(x.ifac_size_bytes(), 16);
}

#[test]
fn ifac_size_bits_to_bytes() {
    for (bits, bytes) in [(128u32, 16usize), (64, 8)] {
        let cfg: Config = toml::from_str(&format!(
            "[interface.s]\nmode = \"full\"\npassphrase = \"p\"\nifac_size = {bits}"
        ))
        .unwrap();
        assert_eq!(cfg.interface.get("s").unwrap().ifac_size_bytes(), bytes);
    }
}

#[test]
fn ifac_size_below_min_falls_back() {
    // RNS gate: accepted only if >= IFAC_MIN_SIZE*8 (=8 bits); otherwise default.
    let cfg: Config = toml::from_str(
        r#"[interface.s]
mode = "full"
passphrase = "p"
ifac_size = 4"#,
    )
    .unwrap();
    assert_eq!(cfg.interface.get("s").unwrap().ifac_size_bytes(), 16);
}

#[test]
fn ifac_enabled_with_only_passphrase() {
    // RNS: IFAC is active with netname OR netkey — a passphrase alone is enough.
    let cfg: Config =
        toml::from_str("[interface.s]\nmode = \"full\"\npassphrase = \"only\"").unwrap();
    assert!(cfg.interface.get("s").unwrap().ifac_enabled());
}

#[test]
fn resolve_ifac_none_without_segment() {
    // No ifac interface → None (IFAC off, wire backward-compat).
    let cfg: Config = toml::from_str("[interface.x]\nmode = \"full\"").unwrap();
    assert!(matches!(cfg.resolve_ifac(), Ok(None)));
    assert!(matches!(Config::default().resolve_ifac(), Ok(None)));
}

#[test]
fn resolve_ifac_some_when_enabled() {
    // Interface with network_name/passphrase → Some(IfacContext).
    let cfg: Config = toml::from_str(
        "[interface.seg]\nmode = \"full\"\nnetwork_name = \"n\"\npassphrase = \"p\"\nifac_size = 128",
    )
    .unwrap();
    assert!(matches!(cfg.resolve_ifac(), Ok(Some(_))));
}

#[test]
fn announce_default_is_production_safe() {
    // PROD-NET-ANNOUNCE-DEFAULT: the compiled default (what goes to production on
    // Android, where config.toml is absent) = 240s, mirroring the RNS standard.
    assert_eq!(DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS, 240);
    assert_eq!(Config::default().announce.self_interval_secs, 240);
    assert_eq!(
        toml::from_str::<Config>("")
            .unwrap()
            .announce
            .self_interval_secs,
        240
    );
    // a config-file override still beats the default (Stand A relies on this).
    let dev: Config = toml::from_str(r#"announce.self_interval_secs = 10"#).unwrap();
    assert_eq!(dev.announce.self_interval_secs, 10);
}

#[test]
fn partial_announce_section_keeps_other_defaults() {
    let cfg: Config = toml::from_str(r#"announce.self_interval_secs = 30"#).unwrap();
    assert_eq!(cfg.announce.self_interval_secs, 30);
    assert!((cfg.announce.rate_cap_percent - 2.0).abs() < 1e-6); // default
}

/// Backlog line `IFAC-SEGMENT-CHOSEN-AT-RANDOM`: a config with several
/// IFAC segments is rejected, not resolved by a coin toss.
///
/// Printing in these arms is an execution proof (how many sections the arm
/// actually saw), not a debug trace in the library: "did not crash"
/// does not count as acceptance. The workspace lint `print_stdout` is lifted for
/// this module only — the same approach as in `stamp.rs`.
#[allow(clippy::print_stdout)]
mod ifac_segments {
    use super::*;

    /// Measurement scene: two interfaces, both with IFAC enabled. It is on this one that
    /// the 8/12 split by the chosen segment was observed over 20 runs of one
    /// binary.
    const TWO_IFAC_SEGMENTS: &str = r#"
[interface.wlan0]
mode = "full"
network_name = "alpha"
passphrase = "SECRET-ALPHA"

[interface.eth0]
mode = "full"
network_name = "bravo"
passphrase = "SECRET-BRAVO"
"#;

    /// Write the config to a temporary file: `load_or_default` reads a path,
    /// not a string, and the refusal must be checked on the live load path.
    fn write_tmp_config(tag: &str, body: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "min-config-{tag}-{}-{}.toml",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::write(&p, body).expect("write tmp config");
        p
    }

    /// Two IFAC segments = a question to which the node has no answer: the IFAC context
    /// is node-global, per-interface routing is not implemented. Before this fix
    /// `resolve_ifac` took an ARBITRARY segment via `HashMap::values().find`
    /// — 20 runs of one binary on one config gave an 8/12 split by the
    /// chosen segment, that is, the choice changed ACROSS RESTARTS and wrote
    /// nothing to the log.
    ///
    /// The refusal TEXT is checked, not the fact of refusal: a message that does not name
    /// both segments does not let the operator remove the extra one.
    #[test]
    fn two_ifac_segments_are_refused_by_name() {
        let path = write_tmp_config("two-ifac", TWO_IFAC_SEGMENTS);
        let text = std::fs::read_to_string(&path).expect("read back");
        let loaded = Config::load_or_default(&path);
        // Remove the file BEFORE the assertions: a crash of the arm must not leave
        // junk in `temp_dir()` (`TEST-TMPDIR-LEFTOVERS`).
        let _ = std::fs::remove_file(&path);

        // Execution proof: the arm asserts that the scene ACTUALLY
        // contains two enabled segments, that is, the `>= 2` branch is reachable,
        // not "did not crash".
        let parsed: Config = toml::from_str(&text).expect("the scene parses");
        let sections = parsed.interface.len();
        let enabled = parsed
            .interface
            .values()
            .filter(|i| i.ifac_enabled())
            .count();
        println!("ARM two_ifac sections={sections} ifac_enabled={enabled}");
        assert_eq!(sections, 2, "the scene must carry two sections");
        assert_eq!(enabled, 2, "both sections must have IFAC enabled");

        let err = loaded.expect_err("two IFAC segments must be rejected");
        let msg = format!("{err:#}");
        println!("ARM two_ifac refusal: {msg}");

        for needle in ["wlan0", "eth0", "alpha", "bravo"] {
            assert!(msg.contains(needle), "the refusal has no `{needle}`: {msg}");
        }
        assert!(
            msg.contains(&format!("{enabled} configured")),
            "the refusal does not name the segment count: {msg}"
        );
        // The refusal goes to the node log — the segment's passphrase cannot be in it.
        for secret in ["SECRET-ALPHA", "SECRET-BRAVO"] {
            assert!(
                !msg.contains(secret),
                "passphrase leaked into the refusal: {msg}"
            );
        }
    }

    /// The refusal text must read IDENTICALLY at every start — otherwise it
    /// repeats exactly the defect it cures. The `HashMap` iteration order
    /// is randomised, so the names are sorted.
    ///
    /// The power is named: with an unsorted listing six segments
    /// would match the sorted order with probability 1/6! = 1/720 per
    /// comparison, so the guard is not decorative.
    #[test]
    fn refusal_text_is_stable_across_hashmap_orderings() {
        // `if3` is deliberately without `network_name` — IFAC is enabled by one
        // passphrase. This branch covers `UNNAMED_IFAC_SEGMENT`: a segment
        // without a name must appear in the refusal as a placeholder, not vanish from
        // the listing (otherwise the operator would not know what to remove).
        const UNNAMED_INDEX: usize = 3;
        let body: String = (0..6)
            .map(|i| {
                let ifac = if i == UNNAMED_INDEX {
                    "passphrase = \"only-pass\"".to_string()
                } else {
                    format!("network_name = \"seg{i}\"")
                };
                format!("[interface.if{i}]\nmode = \"full\"\n{ifac}\n\n")
            })
            .collect();

        let mut seen: Vec<String> = Vec::new();
        for _ in 0..64 {
            let cfg: Config = toml::from_str(&body).unwrap();
            assert_eq!(cfg.interface.len(), 6);
            let msg = format!(
                "{:#}",
                cfg.validate_ifac(Path::new("scene.toml"))
                    .expect_err("six segments")
            );
            seen.push(msg);
        }
        println!("ARM stability compared={} distinct={}", seen.len(), {
            let mut u = seen.clone();
            u.sort();
            u.dedup();
            u.len()
        });
        assert_eq!(seen.len(), 64, "the arm must compare 64 messages");
        assert!(
            seen.windows(2).all(|w| w[0] == w[1]),
            "refusal text changed between parses: {seen:?}"
        );
        let first = &seen[0];
        assert!(
            first.contains(&format!(
                "[interface.if{UNNAMED_INDEX}] network_name={}",
                Config::UNNAMED_IFAC_SEGMENT
            )),
            "a segment without network_name dropped out of the refusal: {first}"
        );
        assert!(
            !first.contains("only-pass"),
            "passphrase leaked into the refusal: {first}"
        );
        let order: Vec<usize> = (0..6)
            .map(|i| first.find(&format!("if{i}")).expect("segment in the text"))
            .collect();
        assert!(
            order.windows(2).all(|w| w[0] < w[1]),
            "segments are not listed by name: {first}"
        );
    }

    /// Non-regression: ONE segment loads and resolves exactly as before.
    #[test]
    fn one_ifac_segment_still_loads_and_resolves() {
        let path = write_tmp_config(
            "one-ifac",
            "[interface.seg]\nmode = \"full\"\nnetwork_name = \"n\"\npassphrase = \"p\"\n",
        );
        let loaded = Config::load_or_default(&path);
        let _ = std::fs::remove_file(&path);
        let cfg = loaded.expect("one segment loads");
        let enabled = cfg.interface.values().filter(|i| i.ifac_enabled()).count();
        println!(
            "ARM one_ifac sections={} ifac_enabled={enabled}",
            cfg.interface.len()
        );
        assert_eq!(cfg.interface.len(), 1);
        assert_eq!(
            enabled, 1,
            "the arm must take the exactly-one-segment branch"
        );
        assert!(
            matches!(cfg.resolve_ifac(), Ok(Some(_))),
            "IFAC must stay enabled"
        );
    }

    /// `IFAC-RESOLVE-CANNOT-EXPRESS-REFUSAL`: a `Config` assembled BYPASSING
    /// `load_or_default` (`toml::from_str` — exactly it), is covered by the same
    /// refusal as the file.
    ///
    /// Measurement BEFORE the fix on this same scene: `resolve_ifac` returned
    /// `Some(...)`: a working IFAC context assembled from the segment `bravo`
    /// (`eth0`, first by the SORTED name), with two named
    /// by the operator. There was nothing to express the refusal with, so the only
    /// guard stood at load time.
    #[test]
    fn bypass_config_with_two_segments_is_refused_too() {
        let cfg: Config = toml::from_str(TWO_IFAC_SEGMENTS).expect("the scene parses");
        let enabled = cfg.interface.values().filter(|i| i.ifac_enabled()).count();
        println!(
            "ARM bypass sections={} ifac_enabled={enabled}",
            cfg.interface.len()
        );
        assert_eq!(enabled, 2, "the scene must carry two enabled segments");

        // `expect_err` is unavailable here: `IfacContext` is not `Debug` (and must not
        // be — it holds key material), so the parsing is explicit.
        let refusal = match cfg.resolve_ifac() {
            Ok(_) => panic!("two segments must be a refusal, not a choice"),
            Err(refusal) => refusal,
        };
        let msg = refusal.to_string();
        println!("ARM bypass refusal: {msg}");
        assert_eq!(refusal.configured, 2);
        assert_eq!(refusal.supported, Config::MAX_IFAC_SEGMENTS);
        for needle in ["wlan0", "eth0", "alpha", "bravo"] {
            assert!(msg.contains(needle), "the refusal has no `{needle}`: {msg}");
        }
        for secret in ["SECRET-ALPHA", "SECRET-BRAVO"] {
            assert!(
                !msg.contains(secret),
                "passphrase leaked into the refusal: {msg}"
            );
        }
    }

    /// The two answers of `resolve_ifac` no longer merge: "not configured" and
    /// "unsupported" are distinguishable BY TYPE, not by re-asking the config.
    #[test]
    fn absent_and_unsupported_are_distinguishable() {
        let absent: Config = toml::from_str("").unwrap();
        let unsupported: Config = toml::from_str(TWO_IFAC_SEGMENTS).unwrap();
        assert!(
            matches!(absent.resolve_ifac(), Ok(None)),
            "IFAC is not configured"
        );
        assert!(unsupported.resolve_ifac().is_err(), "config not supported");
    }

    /// Non-regression: ZERO segments — loading passes, `resolve_ifac` = `None`
    /// (IFAC off, bytes on the wire as before).
    #[test]
    fn zero_ifac_segments_load_and_resolve_none() {
        let path = write_tmp_config(
            "zero-ifac",
            "[interface.a]\nmode = \"full\"\n\n[interface.b]\nmode = \"full\"\n",
        );
        let loaded = Config::load_or_default(&path);
        let _ = std::fs::remove_file(&path);
        let cfg = loaded.expect("interfaces without IFAC load");
        let enabled = cfg.interface.values().filter(|i| i.ifac_enabled()).count();
        println!(
            "ARM zero_ifac sections={} ifac_enabled={enabled}",
            cfg.interface.len()
        );
        assert_eq!(
            cfg.interface.len(),
            2,
            "two sections without IFAC is a legal config"
        );
        assert_eq!(enabled, 0, "the arm must take the zero-segments branch");
        assert!(matches!(cfg.resolve_ifac(), Ok(None)));
    }
}

/// Backlog line `AUTOIFACE-GROUP-ID-NOT-CONFIGURABLE`: the half in
/// `min-transport` was done long ago (`DiscoveryConfig.group_id`), the hole
/// was outside — the field did not exist in the config; the measurement
/// `grep -c group_id crates/min-node/src/config.rs` gave **0**.
#[allow(clippy::print_stdout)]
mod auto_iface_group {
    use super::*;

    #[test]
    fn group_id_comes_from_config_and_defaults_to_rns_constant() {
        let named: Config = toml::from_str("[auto_iface]\ngroup_id = \"alpha\"\n")
            .expect("the [auto_iface] section must parse");
        println!("ARM auto_iface named={:?}", named.auto_iface.group_id);
        assert_eq!(named.auto_iface_group_id(), b"alpha".to_vec());

        let bare: Config = toml::from_str("").expect("empty config");
        assert!(bare.auto_iface.group_id.is_none(), "help: field is empty");
        assert_eq!(
            bare.auto_iface_group_id(),
            min_transport::auto_iface::DEFAULT_GROUP_ID.to_vec(),
            "without the section the wire must stay as before"
        );
    }

    /// The point of the line is not the field, but that the group separates the SCENE: two
    /// different values must yield both a different multicast address and a different
    /// peering hash. An identical address with a different group would mean that
    /// there is no segmentation, yet the field exists.
    #[test]
    fn different_groups_segment_both_halves() {
        use min_transport::auto_iface::{discovery_config_for, peering_hash};
        let alpha: Config = toml::from_str("[auto_iface]\ngroup_id = \"alpha\"\n").unwrap();
        let bravo: Config = toml::from_str("[auto_iface]\ngroup_id = \"bravo\"\n").unwrap();
        let addr = "fe80::1".parse().expect("link-local");

        let a = discovery_config_for(&alpha.auto_iface_group_id(), "eth0".into(), 2, addr);
        let b = discovery_config_for(&bravo.auto_iface_group_id(), "eth0".into(), 2, addr);
        println!("ARM auto_iface mcast a={} b={}", a.mcast_addr, b.mcast_addr);
        assert_ne!(a.mcast_addr, b.mcast_addr, "multicast address must differ");
        assert_ne!(
            peering_hash(&a.group_id, "fe80::1"),
            peering_hash(&b.group_id, "fe80::1"),
            "peering hash must differ"
        );

        // Control: the default config gives exactly the previous wire.
        let bare: Config = toml::from_str("").unwrap();
        let d = discovery_config_for(&bare.auto_iface_group_id(), "eth0".into(), 2, addr);
        assert_eq!(
            d.group_id,
            min_transport::auto_iface::DEFAULT_GROUP_ID.to_vec()
        );
    }
}

/// Backlog line `ANNOUNCE-RATE-CAP-ACCEPTS-NEGATIVE-AND-NAN`: an operator's typo
/// in a numeric field makes the node unreachable, and the loader stays silent.
/// Printing is an execution proof (which value the arm actually
/// saw in the parsed config), so `print_stdout` is lifted specifically.
#[allow(clippy::print_stdout)]
mod announce_numeric {
    use super::*;

    fn write_tmp_config(tag: &str, body: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "min-config-{tag}-{}-{}.toml",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::write(&p, body).expect("write tmp config");
        p
    }

    /// A refusal at load time, not saturation at runtime. The TEXT is checked:
    /// a message that does not name the field and the value seen does not let
    /// the operator find the line in their own `config.toml`.
    #[test]
    fn negative_and_nan_rate_cap_are_refused_by_name() {
        for (tag, body) in [
            ("neg", "announce.rate_cap_percent = -1.0\n"),
            ("nan", "announce.rate_cap_percent = nan\n"),
            ("inf", "announce.rate_cap_percent = inf\n"),
            ("over", "announce.rate_cap_percent = 101.0\n"),
        ] {
            // Execution proof: the scene ACTUALLY carries an invalid
            // value, that is, the checked branch is reachable, and not "did not
            // crash on an empty config".
            let parsed: Config = toml::from_str(body).expect("the scene parses");
            let seen = parsed.announce.rate_cap_percent;
            println!("ARM rate_cap tag={tag} parsed={seen}");
            assert!(
                !seen.is_finite() || !(0.0..=100.0).contains(&seen),
                "scene {tag} must carry an invalid percent, but carries {seen}"
            );

            let path = write_tmp_config(tag, body);
            let loaded = Config::load_or_default(&path);
            let _ = std::fs::remove_file(&path);

            let err = loaded.expect_err("an invalid percent must be rejected");
            assert!(
                matches!(err, ConfigError::Unsupported { .. }),
                "{tag}: expected Unsupported, got {err:?}"
            );
            let msg = format!("{err:#}");
            println!("ARM rate_cap refusal {tag}: {msg}");
            assert!(
                msg.contains("announce.rate_cap_percent"),
                "{tag}: the refusal must name the field — {msg}"
            );
        }
    }

    /// Positive control: legitimate values still load.
    /// Zero is an expressible intent to "stay silent" (three e2e arms rely on it
    /// `min-node/tests`), not a finger slip, and it must not be rejected.
    #[test]
    fn legal_rate_cap_values_still_load() {
        for (tag, body, want) in [
            ("zero", "announce.rate_cap_percent = 0.0\n", 0.0f32),
            ("two", "announce.rate_cap_percent = 2.0\n", 2.0),
            ("full", "announce.rate_cap_percent = 100.0\n", 100.0),
        ] {
            let path = write_tmp_config(tag, body);
            let loaded = Config::load_or_default(&path);
            let _ = std::fs::remove_file(&path);
            let cfg = loaded.unwrap_or_else(|e| panic!("{tag} must load: {e:#}"));
            println!(
                "ARM rate_cap ok tag={tag} value={}",
                cfg.announce.rate_cap_percent
            );
            assert!((cfg.announce.rate_cap_percent - want).abs() < 1e-6);
        }
    }
}

/// TASK-213: the IFAC passphrase is a shared secret of the segment;
/// `Debug` of the config must not print it.
#[test]
fn interface_debug_does_not_print_the_passphrase() {
    let iface = InterfaceConfig {
        mode: InterfaceMode::default(),
        network_name: Some("net".into()),
        passphrase: Some("hunter2-segment".into()),
        ifac_size: None,
    };
    let shown = format!("{iface:?}");
    assert!(!shown.contains("hunter2"), "passphrase in Debug: {shown}");
    assert!(shown.contains("net"));
}

/// TASK-336: the card's per-file limit is the smaller cap, and either cap at
/// zero turns the node's file holding off.
#[test]
fn the_announced_file_limit_is_the_smaller_cap_and_zero_turns_it_off() {
    let with = |quota: u64, max_file: u64| PropagationConfig {
        file_quota_bytes: quota,
        max_file_bytes: max_file,
        ..Default::default()
    };
    assert_eq!(
        PropagationConfig::default().announced_max_file_bytes(),
        DEFAULT_MAX_FILE_BYTES
    );
    assert_eq!(with(100, 1_000).announced_max_file_bytes(), 100);
    assert_eq!(with(0, 1_000).announced_max_file_bytes(), 0);
    assert_eq!(with(1_000, 0).announced_max_file_bytes(), 0);
    let cfg: Config = toml::from_str(
        "[propagation]\nfile_quota_bytes = 0\nmax_file_bytes = 5\nfile_disk_reserve_bytes = 7\n",
    )
    .unwrap();
    assert_eq!(cfg.propagation.announced_max_file_bytes(), 0);
    assert_eq!(cfg.propagation.file_disk_reserve_bytes, 7);
}

/// TASK-627: a service node relays, announces and answers on its permanent
/// address in both roles; only the mail role holds mail; the limits read
/// from the file stay as they were.
#[test]
fn into_service_sets_the_role_over_the_file() {
    let mut file = Config::default();
    file.propagation.file_disk_reserve_bytes = 7;
    for (role, mail) in [(ServiceRole::Relay, false), (ServiceRole::Mail, true)] {
        let c = file.clone().into_service(role);
        assert_eq!(c.transport.mode, TransportMode::On, "{role:?} relays");
        assert!(c.announce.personal, "{role:?} announces itself");
        assert!(
            c.announce.answers_permanent,
            "{role:?} answers on its address"
        );
        assert_eq!(c.propagation.enabled, mail, "{role:?} holds mail");
        assert_eq!(c.propagation.file_disk_reserve_bytes, 7, "limits kept");
    }
    // Control: the file itself is a person's node.
    assert_eq!(file.transport.mode, TransportMode::Off);
    assert!(!file.announce.personal && !file.propagation.enabled);
}
