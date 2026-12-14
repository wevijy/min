// SPDX-License-Identifier: Apache-2.0
//! Named channel presets. The numbers are **model values, not measured**:
//! order of magnitude of typical technologies, a starting point for scenarios
//! (override any field via TOML `[link]` or a structural literal).

use crate::link::{LinkModel, LossModel, MtuPolicy};

/// Default BLE MTU: synchronized with
/// `min_transport::DEFAULT_BLE_MTU` (ble-reticulum), checked by a test.
pub const BLE_MTU: usize = 185;
/// BLE fragment header (`BleFragmenter::HEADER_SIZE`): payload
/// of a fragment = MTU − header.
pub const BLE_FRAG_HEADER: usize = 5;
/// TASK-745: the BLE link's supervision timeout, after which both ends
/// hear a silent connection gone. The app sets no connection parameters
/// (`BleRadioManager.connectGatt`, no `requestConnectionPriority`), so the
/// Android stack's default applies: `BTM_BLE_CONN_TIMEOUT_DEF 500` in AOSP
/// `packages/modules/Bluetooth/system/stack/include/btm_ble_api_types.h`
/// (main, read 2026-12-14), in the Core spec's unit of 10 ms (Vol 6 Part B
/// §4.5.2; range 100 ms .. 32 s, `BTM_BLE_CONN_SUP_TOUT_MAX 0x0C80`). The
/// peer's controller may ask for other parameters; not measured on phones.
pub const BLE_SUPERVISION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// Typical LoRa frame (SX127x FIFO).
pub const LORA_MTU: usize = 255;
/// Wi-Fi adhoc / AutoInterface UDP datagram: the link-layer MTU. Packets
/// larger than that are IP-fragmented (`MtuPolicy::Fragment`), fragment = MTU.
pub const WIFI_ADHOC_MTU: usize = 1_400;
/// **Measured** (not derived) size of the production announce on the wire:
/// `--trace packets` on `line_convergence`, 2026-07-29: **187 B** of its own and
/// **211 B** relayed (+24 = `transport_id` HEADER_2).
///
/// Layout: `min_packet::MIN_ANNOUNCE_LEN` = 175 + 12 B of profile v2
/// (`[tag][len name][name][len status][len prekey]` with the name `node1` and empty
/// status/prekey). There is no PQ material on the wire at all: ANNOUNCE-A5 moved
/// the ML-DSA key, the ML-DSA signature and the ML-KEM prekey into the addressed PQ bundle
/// (`min_ratchet::pq_bundle`, fetched once per contact lifetime).
///
/// The previous constant name: `PQ_ANNOUNCE_WIRE_BYTES` = 7008 (measured 2026-07-27).
/// Renamed on purpose, not "the number updated": its MEANING changed, and
/// the compiler must surface both call sites where the loss probability was computed,
/// otherwise the tests would keep asserting 39 fragments under the new
/// value. The difference is **37.5×**.
pub const SLIM_ANNOUNCE_WIRE_BYTES: usize = 187;

impl LinkModel {
    /// Wired/local TCP: ~1ms, 100 Mbit/s, no loss.
    pub fn preset_tcp_lan() -> Self {
        Self {
            latency_ms: 1,
            bandwidth_bps: 100_000_000,
            loss: LossModel::Uniform { p: 0.0 },
            dup_p: 0.0,
            reorder_p: 0.0,
            mtu: 65_536,
            mtu_policy: MtuPolicy::Drop,
        }
    }

    /// Internet WAN: ~40ms, 10 Mbit/s, rare loss.
    pub fn preset_tcp_wan() -> Self {
        Self {
            latency_ms: 40,
            bandwidth_bps: 10_000_000,
            loss: LossModel::Uniform { p: 0.001 },
            dup_p: 0.0,
            reorder_p: 0.01,
            mtu: 65_536,
            mtu_policy: MtuPolicy::Drop,
        }
    }

    /// Wi-Fi adhoc/multicast (AutoInterface): ~3ms, 20 Mbit/s, ~1% loss.
    /// UDP datagram: packets larger than the MTU are IP-fragmented
    /// (`MtuPolicy::Fragment`): loss of any IP fragment = loss of the packet
    /// (`LossModel::PerFragment`). A small packet (< MTU) = 1 fragment = flat
    /// ~1%. (The previous example "PQ-announce ~5.4KB = 4 fragments" was removed: after
    /// `ANNOUNCE-A5` the business card of 187 B = one fragment. The mechanism holds: the inflation
    /// of the packet gets more expensive predictably, but the illustration was on a number
    /// that no longer exists.)
    pub fn preset_wifi_adhoc() -> Self {
        Self {
            latency_ms: 3,
            bandwidth_bps: 20_000_000,
            loss: LossModel::PerFragment {
                frag_payload: WIFI_ADHOC_MTU,
                p_frag: 0.01,
            },
            dup_p: 0.001,
            reorder_p: 0.01,
            mtu: WIFI_ADHOC_MTU,
            mtu_policy: MtuPolicy::Fragment,
        }
    }

    /// BLE: ~30ms, ~700 kbit/s, loss per fragment 2% (loss of a fragment =
    /// loss of the packet). A5: slim announce 187 B = 2 fragments ⇒ p_pkt ≈ 0.04
    /// (was 7008 B = 39 fragments and 0.55).
    /// `MtuPolicy::Fragment`: packets larger than the MTU pass through
    /// the lower layer's BLE fragmentation.
    pub fn preset_ble() -> Self {
        Self {
            latency_ms: 30,
            bandwidth_bps: 700_000,
            loss: LossModel::PerFragment {
                frag_payload: BLE_MTU - BLE_FRAG_HEADER,
                p_frag: 0.02,
            },
            dup_p: 0.0,
            // TASK-745 (decision): one BLE connection delivers in
            // order (the link layer retransmits in sequence).
            reorder_p: 0.0,
            mtu: BLE_MTU,
            mtu_policy: MtuPolicy::Fragment,
        }
    }

    /// LoRa: ~500ms, ~5 kbit/s, 5% loss, hard MTU 255 without fragmentation.
    ///
    /// ⚠️ The previous revision of this doc block justified `Drop` by saying "RNS itself
    /// keeps packets < MTU". For OUR Resource layer this is wrong, and on it
    /// a whole reading of the scene rested: see
    /// `tests::lora_preset_drops_every_resource_part`.
    ///
    /// # First contact over LoRa drops to zero, and there are TWO walls on the path, in order
    ///
    /// The order matters: a reader who knows only about the second will go tuning
    /// `latency_ms` and `bandwidth_bps` and will not move the zero by an inch.
    ///
    /// 1. **MTU, and it is first.** `SDU == LINK_MDU`, so `resource_part` on the
    ///    wire weighs 475 B (`HEADER_MINSIZE_LINK` 19 + `LINK_ENVELOPE_OVERHEAD`
    ///    42 + `LINK_MDU` 414) against a 255 B frame, and with `MtuPolicy::Drop` it
    ///    dies in `net.rs` on the comparison `len > link.mtu`: BEFORE delay, bandwidth
    ///    and loss. Deterministic, no seed and no time. Measurement:
    ///    `mtu_drop` on the parts **101 of 101**, `ok` on the parts zero, although the
    ///    187 B business card passes 30 times. The PQ bundle is built from the parts ⇒ it does not
    ///    move ⇒ `ctx.ratchet = 0`.
    /// 2. **Capacity, and it is NOT MEASURED by this measurement.** `mtu_drop 101/101`
    ///    proves the first wall and says nothing about what lies behind it.
    ///    A counterfactual with exactly one lever swapped (`--set link.mtu=65536`,
    ///    the same 500 ms / 5 kbit/s / 5%) reveals that it exists: `Ratchet`
    ///    appears and takes 55.9% of the air, delivery is still 0.000, but now with
    ///    occupancy 59.5%, collisions 4.4% and 131 frames dropped out of 371.
    ///    This is a reading of the counterfactual scene, not of the combat preset.
    pub fn preset_lora() -> Self {
        Self {
            latency_ms: 500,
            bandwidth_bps: 5_000,
            loss: LossModel::Uniform { p: 0.05 },
            dup_p: 0.0,
            reorder_p: 0.0,
            mtu: LORA_MTU,
            mtu_policy: MtuPolicy::Drop,
        }
    }

    /// Preset by name (TOML `preset = "..."`).
    pub fn preset_by_name(name: &str) -> Option<Self> {
        match name {
            "tcp_lan" => Some(Self::preset_tcp_lan()),
            "tcp_wan" => Some(Self::preset_tcp_wan()),
            "wifi_adhoc" => Some(Self::preset_wifi_adhoc()),
            "ble" => Some(Self::preset_ble()),
            "lora" => Some(Self::preset_lora()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ble_mtu_matches_min_transport_default() {
        assert_eq!(BLE_MTU, min_transport::DEFAULT_BLE_MTU as usize);
    }

    /// TASK-745 (decision): the BLE preset does not reorder.
    #[test]
    fn the_ble_preset_delivers_in_order() {
        assert_eq!(LinkModel::preset_ble().reorder_p, 0.0);
    }

    #[test]
    fn preset_by_name_roundtrip() {
        for name in ["tcp_lan", "tcp_wan", "wifi_adhoc", "ble", "lora"] {
            assert!(LinkModel::preset_by_name(name).is_some(), "{name}");
        }
        assert!(LinkModel::preset_by_name("adsl").is_none());
    }

    /// ANNOUNCE-A5: the cost of the business card on BLE. The test was flipped together with the
    /// slice:
    /// it used to pin that the announce **does not arrive** (39 fragments,
    /// p ≈ 0.55), now it pins that it arrives (2 fragments, p ≈ 0.04).
    /// If it starts seeing severe loss again, it means the broadcast path has
    /// got PQ material back.
    #[test]
    fn ble_slim_announce_loss_is_low() {
        let ble = LinkModel::preset_ble();
        let p = ble.loss.packet_loss_p(SLIM_ANNOUNCE_WIRE_BYTES);
        let frag_payload = BLE_MTU - BLE_FRAG_HEADER;
        let frags = SLIM_ANNOUNCE_WIRE_BYTES.div_ceil(frag_payload);
        assert_eq!(frags, 2, "the slim card must fit into 2 fragments");
        assert!(p < 0.05, "2 fragments × 2% ⇒ p_pkt ≈ 0.04, got {p}");
    }

    /// `SIM-LORA-FIRST-CONTACT-INFEASIBLE`: why `lora` drops to zero, and what
    /// exactly this zero means.
    ///
    /// **What the backlog records.** "On `link.preset=lora` (500 ms, 5 kbit/s)
    /// both arms give 120 of 120 runs at zero with `ctx.ratchet = 0`". The outcome
    /// is right, but the cause in the record is named wrongly: at 500 ms and 5 kbit/s the zero
    /// `ctx.ratchet` has no relation to it.
    ///
    /// **Measurement 2026-09-01, `ble_secure_1_1` + `--set link.preset=lora`
    /// `--set medium.preset=lora`, `--trace packets`, scene seed.** Breakdown of 219
    /// packet trace records by outcome:
    ///
    /// | outcome | mechanism | n | bytes |
    /// |---|---|---|---|
    /// | `mtu_drop` | `resource_part` | **101** | 475 |
    /// | `ok` | `announce` | 30 | 187 |
    /// | `ok` | `link_request` / `link_proof` | 6 / 6 | 94 / 118 |
    /// | `ok` | `resource_req` / `resource_adv` | 46 / 6 | 102-110 / 191 |
    /// | `loss` | (all classes) | 6 | 88-187 |
    ///
    /// `ok` records for `resource_part`: **zero out of 101**. Not one part
    /// made it onto the air at all: it dies at `net.rs:729` (`len > link.mtu`
    /// under [`MtuPolicy::Drop`]), i.e. BEFORE delay, BEFORE bandwidth and BEFORE loss.
    /// The PQ bundle is built from the parts ⇒ it does not move ⇒ no ratchet to start from,
    /// hence `ctx.ratchet = 0`. Medium occupancy in that arm 41.4%, the queue
    /// dropped 0 frames: the channel was not even the bottleneck.
    ///
    /// **Counterfactual (exactly ONE lever swapped: `--set link.mtu=65536`;
    /// 500 ms, 5 kbit/s and 5% loss are the same).** `Ratchet` appears and takes
    /// **55.9%** of the air, `ResourcePart` 26.2%: a mechanism that "was absent"
    /// is executed. Delivery is still 0.000, but for a different reason and with
    /// other instruments: occupancy 59.5%, collisions 4.4%,
    /// the queue **dropped 131 frames out of 371**, a wait of 110 s with 151 s of air.
    /// So there are two walls, in sequence: MTU, and only behind it: capacity.
    ///
    /// **What this test guards.** The first wall, by arithmetic, without a scene: the part
    /// is cut to OUR Link budget (`min-resource`: `SDU == LINK_MDU`), and on the
    /// wire it is wider than a LoRa frame. The control half (the card passes)
    /// is mandatory: without it "everything is dropped" would be true at any MTU and would
    /// not tell the arms apart.
    #[test]
    fn lora_preset_drops_every_resource_part() {
        use min_packet::mtu;

        // // Exactly the same sum that `min-resource` checks to confirm that the part
        // // survives relaying (`min-resource/src/consts.rs`, `SDU == LINK_MDU`).
        let part_wire = mtu::HEADER_MINSIZE_LINK + mtu::LINK_ENVELOPE_OVERHEAD + mtu::LINK_MDU;
        // // A literal, not a name: the test must go red on a CHANGE OF VALUE, not
        // // follow it. 475 is the measured width of the part in the trace above;
        // // TASK-636 widened the part to 499 B (19 + 42 + 438), and a wider part
        // // only moves further past a LoRa frame.
        assert_eq!(
            part_wire, 499,
            "the Resource-part width on the wire changed; the measurement in the header              (475 B, 101 records) no longer describes this code"
        );

        let lora = LinkModel::preset_lora();
        assert_eq!(
            lora.mtu_policy,
            MtuPolicy::Drop,
            "the preset no longer drops large frames — the wall described above,              is gone, and with it the point of this test"
        );
        assert!(
            part_wire > lora.mtu,
            "part {part_wire} B no longer exceeds the LoRa frame {} B: if this is a              deliberate edit, rewrite the header with it — zero              `ctx.ratchet` on lora was explained exactly by this",
            lora.mtu
        );

        // // Control half: the business card fits into a frame, so "everything dropped"
        // // is false, and the discriminator for the assertion above exists. In the trace: 30 `ok`.
        assert!(
            SLIM_ANNOUNCE_WIRE_BYTES <= lora.mtu,
            "card {SLIM_ANNOUNCE_WIRE_BYTES} B does not fit into the LoRa frame {} B:              then on lora NOTHING passes at all, and the backlog entry              («first contact does not come together») would mean something else",
            lora.mtu
        );
    }

    #[test]
    fn wifi_adhoc_fragments_not_drops_oversized() {
        // // SIM-FIND-3: a real Wi-Fi/AutoInterface IP-fragments rather than
        // // dropping packets > MTU. The preset must fragment, otherwise
        // // the PQ announce (7 KB) = 100% mtu_drop = an unrealistic blackout.
        let wifi = LinkModel::preset_wifi_adhoc();
        assert_eq!(wifi.mtu_policy, MtuPolicy::Fragment);
        // // A small packet = 1 fragment = flat ~1% (parity with the old Uniform).
        assert!((wifi.loss.packet_loss_p(200) - 0.01).abs() < 1e-9);
        // // A5: the slim business card on Wi-Fi fits in one datagram ⇒ flat
        // // ~1%. Previously there were 6 fragments and an elevated loss here.
        let announce = wifi.loss.packet_loss_p(SLIM_ANNOUNCE_WIRE_BYTES);
        assert!((announce - 0.01).abs() < 1e-9, "got {announce}");
    }
}
