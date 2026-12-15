# Coverage: mechanism × scene

> Created 2026-08-02 (`SIM-COVERAGE-MATRIX`). **Purpose: make the question
> "do we measure everything" checkable, not a matter of opinion.**

The gap `SIM-LONG-BODY-SCENE` ("secure-Resource is not executed by any scene")
was found **by accident**, while closing a neighbouring track. That method does
not work: it finds gaps one at a time, and only those you stumble on. This
document lists the mechanisms of `docs/packet-reliability-matrix.md`
**explicitly** and marks, by MEASUREMENT, which scene executes which one. An
empty cell is a checkable answer, not an impression.

**Maintenance rule:** a new scene or a new packet type gets a row/column here
before merge. A cell left empty on purpose must carry the reason.

---

## 1. Instrument: how "the mechanism is executed" is measured

Before this track the simulator distinguished **8 classes** of packets
(`Announce/Data/PathRequest/LinkRequest/LinkProof/Proof/Preauth/Unparsed`).
All in-link traffic (Resource ADV/REQ/part/PRF/ICL/RCL, MLS handshake, PQ-bundle
request, KEEPALIVE, LINKCLOSE, LRRTT, LINKIDENTIFY, Channel) lay in ONE class,
`Data`. So for most rows of matrix §2, "the scene does not execute the
mechanism" and "there is no instrument" were **indistinguishable**, and any
coverage table would have been about impressions.

**The instrument turned out to be free: the `context` byte in the packet header
is in the clear.** No decryption is needed, and the wire does not change. Added
(`min-sim`, trace schema `4 → 5`):

- `trace::PktCtx` is the mechanism inside the class, taken from
  `DataPacket.context` (`AnnouncePacket.is_path_response` and
  `ProofPacket.kind` use the same trick);
- `summary.transport.tx_by_ctx` is how many **transmissions** of each mechanism
  went on air (counted once per transmission, not per recipient: a broadcast
  = 1);
- `summary.transport.tx_relayed_by_ctx` is how many of those were relays
  (`hops > 0`), that is, a separate cell for the "is relayed" column of table
  §1.

Counting happens **before loss is drawn**. The coverage question is "does the
scene execute the mechanism", not "did the packet arrive". Otherwise a cell
would go dark on a lossy scene and read as "no mechanism".

The context bytes are pinned by the test `data_context_bytes_map_to_mechanisms`
with literals, not with the same constants that the mapping uses.

---

## 2. Coverage table

⚠️ **RE-MEASURED 2026-10-12 (`SIM-COVERAGE-HMU-NOT-ZERO`, TASK-272) on all 42
scenes, tree `dac91e28`.** The survey before it (2026-08-23, 31 scenes, history
below) had eleven scenes added after it, and one of them broke a zero the
table still reported:

| cell | 2026-08-23, 31 scenes | 2026-10-12, 42 scenes |
|---|---|---|
| Resource HMU `0x04` | 0 / 31 | **1 / 42**, 2 (`res_serialize_contention`) |
| Data with unknown context | 3 / 31, 5 | **39 / 42**, 2369 |

`res_serialize_contention` (added 2026-09-08, `9ee53529`) sends a
`payload_bytes = 32768` body, about 76 parts. That is above the HMU threshold
§3.4 and §7 measured on `long_body` with `--set` (1 HMU at 32 KB, zero at
16 KB), so §3.4 holds: HMU needs a large transfer, and the default
`long_body.toml` (4 KB) never sends one.

The second row is not explained by this instrument: `DataOther` merges every
Data context the table has no row for (`0x09`, `0x0A`, `0x12`, `0x14`). The
likely source is `CONTEXT_PAIR_ACK 0x14` (2026-09-30, `56c8d1c7`), acked on every
pair transfer, but splitting the row needs a per-context measurement —
UNCONFIRMED.

Previous re-measurement, kept as history:

⚠️ **RE-MEASURED 2026-08-23 (`SIM-COVERAGE-MATRIX-STALE`). The earlier numbers
were three weeks stale and wrong.** The previous survey was taken on
**2026-08-02 on tree `6561829`**. Many rows closed in those three weeks, and the
table was not re-measured. Of its thirteen zero cells, **eight turned out not to
be zeros**:

| cell | recorded | measurement 2026-08-23 |
|---|---|---|
| `LRRTT 0xFE` | 0 / 27 | **28 / 31**, 1335 transmissions |
| Answer to PathRequest `0x0B` | 0 / 27 | **7 / 31**, 149 |
| Data with unknown context | 0 / 27 | **3 / 31**, 5 |
| `LXMF Data 0x00` | 0 / 27 | **1 / 31**, 38 (`group_air_cost`) |
| Packet PROOF | 0 / 27 | **1 / 31**, 16 (`group_air_cost`) |
| LXMF delivery PROOF | 0 / 27 | **1 / 31**, 16 (`group_air_cost`) |
| `KEEPALIVE 0xFA` | 0 / 27 | **1 / 31**, 6 (`link_lifecycle`) |
| `LINKCLOSE 0xFC` | 0 / 27 | **1 / 31**, 1 (`link_lifecycle`) |

**What this cost.** The same day, a wrong conclusion was drawn from the stale
table and written into the backlog: "the opportunistic branch is reachable by
the call graph but not by behaviour". It is executed by `group_air_cost`, a
scene added that same morning: a group message is already encrypted by MLS, does
not need a secure Link, and travels addressed to the destination. That scene
closed three of the eight cells, and nobody saw it, because they looked at the
table and not at a measurement. **A zero in a stale instrument reads as coverage
exactly like a zero in a missing one**, and the table was created precisely
against the second.

Truly zero cells remain: **four** after the 2026-10-12 survey (five on
2026-08-23, when `resource_hmu` was the fifth by the arithmetic of §3.4), and
each zero makes sense: `link_identify`, `channel` (confirms
`PKT-F13-channel-unwired`), `preauth` (confirms the decision on
`PKT-F4`: the PQ-Link is not wired into production), `unparsed` (an instrument
control: there is no packet type on air that the table would silently miss).

Run: **all 42 scenes** of `crates/min-sim/scenarios/*.toml`, one run per scene
(`--trace off`), 2026-10-12, tree `dac91e28`; 42 of 42 runs finished. The
table and the grid below are this survey; the 2026-08-23 one (31 scenes, tree
`3bbaff6`) is replaced.

**A caveat on the strength of the evidence, so you need not infer it
yourself.** One run per scene is enough to say "the mechanism IS EXECUTED" (one
transmission = a fact). By itself it is a weak basis for "is NEVER executed": a
rare mechanism might not show up on this seed. So every zero cell below is
backed by **a reason in the code or in the scene setup** (§3), not by a single
run.
⚠️ **A run from three weeks ago is an even weaker basis.** Transmission counts
between the two surveys diverged even on live cells (`lxmf` gave 28 and 38 in
two consecutive runs). This is `SIM-DET-RNG`, the determinism ceiling. Between
surveys you can compare the FACT of execution, not the magnitude.

| mechanism | scenes executing | of them relaying | total transmissions | maximum (scene) |
|---|---|---|---|---|
| Announce (own) | **42** / 42 | 15 | 35029 | `prop_peer_mesh_k5` 4804 |
| Answer to PathRequest (`0x0B`) | **17** / 42 | 4 | 254 | `ble_sparse` 217 |
| PathRequest | **18** / 42 | 5 | 2762 | `ble_sparse` 2594 |
| LinkRequest | **39** / 42 | 15 | 4148 | `ble_sparse` 2867 |
| LinkProof | **39** / 42 | 15 | 2102 | `ble_sparse` 1113 |
| Packet PROOF | **3** / 42 | 1 | 485 | `welcome_relay_mesh6` 238 |
| LXMF delivery PROOF | **3** / 42 | 1 | 436 | `welcome_relay_mesh6` 238 |
| LXMF Data `0x00` (addressed to the destination) | **3** / 42 | 1 | 1252 | `welcome_relay_mesh6` 693 |
| MLS handshake + body `0x10` | **27** / 42 | 13 | 6143 | `churn_ring5` 904 |
| PQ-bundle request `0x11` | **27** / 42 | 13 | 1426 | `ble_sparse` 588 |
| Resource ADV `0x02` | **39** / 42 | 15 | 5096 | `ble_sparse` 1308 |
| Resource REQ `0x03` | **39** / 42 | 15 | 11504 | `ble_sparse` 3154 |
| Resource part `0x01` | **39** / 42 | 15 | 40835 | `ble_sparse` 11811 |
| Resource HMU `0x04` | **1** / 42 | 0 | 2 | `res_serialize_contention` 2 |
| Resource PRF `0x05` | **39** / 42 | 15 | 5954 | `ble_sparse` 2161 |
| Resource ICL `0x06` | **2** / 42 | 2 | 97 | `ble_sparse` 75 |
| Resource RCL `0x07` | **2** / 42 | 2 | 21 | `ble_sparse` 17 |
| KEEPALIVE `0xFA` | **11** / 42 | 2 | 310 | `prop_peer_mesh_k5` 74 |
| LRRTT `0xFE` | **39** / 42 | 15 | 1188 | `ble_sparse` 247 |
| LINKIDENTIFY `0xFB` | **0** / 42 | 0 | 0 | — |
| LINKCLOSE `0xFC` | **7** / 42 | 1 | 60 | `ble_sparse` 32 |
| Channel `0x0E` | **0** / 42 | 0 | 0 | — |
| PreauthFragment | **0** / 42 | 0 | 0 | — |
| Data with unknown context | **39** / 42 | 15 | 2369 | `scale_probe_mesh` 354 |
| Failed to parse | **0** / 42 | 0 | 0 | — |


The last two rows are a control of the instrument itself: a zero means that
there is no packet type on the air of the scenes that the table would silently
miss.

Grid (row = scene, `+` = executes, `.` = zero):

```
scene                      an  pr  pq  lr  lp  pp  pl  lx  ra  pb  ad  rq  pt  hm  pf  ic  rc  ka  rt  li  lc  ch  pa  do  un
announce_storm             +   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .
announce_storm_lora        +   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .
ble_crowd                  +   +   +   +   +   .   .   .   +   +   +   +   +   .   +   .   .   +   +   .   .   .   .   +   .
ble_crowd_pernode          +   +   +   +   +   .   .   .   +   +   +   +   +   .   +   .   .   +   +   .   .   .   .   +   .
ble_pq_overhead            +   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .   .
ble_secure_1_1             +   .   .   +   +   .   .   .   +   +   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
ble_sparse                 +   +   +   +   +   .   .   .   +   +   +   +   +   .   +   +   +   +   +   .   +   .   .   +   .
chat_then_peer_left        +   +   +   +   +   .   .   .   +   +   +   +   +   .   +   .   .   +   +   .   +   .   .   +   .
churn_cold                 +   .   .   +   +   .   .   .   +   +   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
churn_direct               +   .   .   +   +   .   .   .   +   +   +   +   +   .   +   .   .   +   +   .   +   .   .   +   .
churn_ring5                +   .   .   +   +   .   .   .   +   +   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
churn_single               +   .   .   +   +   .   .   .   +   +   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
group_air_cost             +   .   .   +   +   +   +   +   .   +   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
line_conv_L12              +   +   +   +   +   .   .   .   +   +   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
line_conv_L3               +   +   +   +   +   .   .   .   +   +   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
line_conv_L5               +   +   +   +   +   .   .   .   +   +   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
line_conv_L8               +   +   +   +   +   .   .   .   +   +   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
line_convergence           +   .   .   +   +   .   .   .   +   +   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
line_lossy_L3              +   .   .   +   +   .   .   .   +   +   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
line_lossy_L5              +   .   .   +   +   .   .   .   +   +   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
line_lossy_L8              +   .   .   +   +   .   .   .   +   +   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
link_lifecycle             +   .   .   +   +   .   .   .   +   .   +   +   +   .   +   .   .   +   +   .   +   .   .   +   .
long_body                  +   .   .   +   +   .   .   .   +   .   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
lossy_sweep                +   .   .   +   +   .   .   .   +   +   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
meet_then_offline          +   +   +   +   +   .   .   .   .   +   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
opportunistic_resume       +   .   .   +   +   .   .   .   +   .   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
pair_delivery_under_crowd  +   .   .   +   +   .   .   .   +   +   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
prop_fanout_concurrency    +   +   +   +   +   .   .   .   .   .   +   +   +   .   +   .   .   +   +   .   .   .   .   +   .
prop_peer_echo             +   +   +   +   +   .   .   .   .   .   +   +   +   .   +   .   .   +   +   .   .   .   .   +   .
prop_peer_mesh_k3          +   +   +   +   +   .   .   .   .   .   +   +   +   .   +   .   .   +   +   .   +   .   .   +   .
prop_peer_mesh_k4          +   +   +   +   +   .   .   .   .   .   +   +   +   .   +   .   .   +   +   .   +   .   .   +   .
prop_peer_mesh_k5          +   +   +   +   +   .   .   .   .   .   +   +   +   .   +   .   .   +   +   .   +   .   .   +   .
prop_peer_sync             +   +   +   +   +   .   .   .   .   .   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
prop_peer_sync_transit     +   +   +   +   +   .   .   .   .   .   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
propagation_offline        +   +   +   +   +   .   .   .   .   .   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
res_serialize_contention   +   .   .   +   +   .   .   .   +   .   +   +   +   +   +   .   .   .   +   .   .   .   .   +   .
ring5_static               +   .   .   +   +   .   .   .   +   +   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
scale_probe_mesh           +   .   .   +   +   .   .   .   +   +   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
scale_probe_ring           +   .   +   +   +   .   .   .   +   +   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
triangle3                  +   .   .   +   +   .   .   .   +   +   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .
welcome_relay_line6        +   .   .   +   +   +   +   +   .   +   +   +   +   .   +   +   +   .   +   .   .   .   .   +   .
welcome_relay_mesh6        +   .   .   +   +   +   +   +   .   +   +   +   +   .   +   .   .   .   +   .   .   .   .   +   .

an=announce  pr=path_response  pq=path_request  lr=link_request  lp=link_proof
pp=proof_packet  pl=proof_lxmf  lx=lxmf(0x00)  ra=ratchet  pb=pq_bundle_req
ad=res_adv  rq=res_req  pt=res_part  hm=res_hmu  pf=res_prf  ic=res_icl  rc=res_rcl
ka=keepalive  rt=lrrtt  li=link_identify  lc=link_close  ch=channel  pa=preauth
do=data_other  un=unparsed
```

---

## 3. Empty cells: four mechanisms

⚠️ **THIS SECTION IS PARTLY INVALID AFTER THE 2026-08-23 SURVEY.** It was written
for thirteen empty cells and explained EACH by a cause. Eight of those
explanations are **refuted by measurement**: the mechanism is executed, so the
explanation of "why it is not executed" is false, however convincing it reads:
`LRRTT 0xFE`, answer to PathRequest `0x0B`, Data with unknown context,
`LXMF Data 0x00`, packet PROOF, LXMF delivery PROOF, `KEEPALIVE 0xFA`,
`LINKCLOSE 0xFC`. Read them below as history, not as fact.

Five remained valid after 2026-08-23: `resource_hmu`, `link_identify`,
`channel`, `preauth`, `unparsed`. The 2026-10-12 survey (42 scenes) leaves
**four**: `resource_hmu` is executed by `res_serialize_contention` (§3.4). Each
is analysed further down in this section.

⚠️ **Lesson of this section for next time.** An explanation of a zero lives only
until the next survey, and there was no survey for three weeks. Rule: re-measure
the table before citing it, and put the survey date next to the number, not only
in the document header.

Of 25 mechanisms, **13 are not executed by ANY scene** — ⚠️ **survey of
2026-08-02; the 2026-10-12 survey (§2) gives four, read this paragraph as
history.** The number is certainly too high, by how much is not
measured; re-measure by table, not by a correction of −N. This is exactly the
case from the lesson one paragraph above. The causes differ, and must not be
mixed: some are cured by a scene, one is not cured at all.

### 3.1. Cause "the opportunistic path is not in the scenes": 3 mechanisms

`lxmf (0x00)`, `proof_lxmf`, `proof_packet` are **zero everywhere**.

All Data traffic of the scenes is addressed to a `link_id`: 1-1 by default is
fail-closed into secure-MLS (`PQ-BODY-1 P1b`), so the branch "LXMF in one packet
to the destination + PROOF in reply" is not executed. PROOF producers exist in
production (`handlers.rs:316/341/421`), but the live path does not reach them.

**This is confirmed independently and earlier:** the header of `ble_sparse.toml`
records the measurement `SIM-FIND-13-S1`: "100% of this `Data` is addressed to
the `link_id`, not to the address (`DataTarget::Single` — zero transmissions)".
It was then read as a property of one scene; the measurement over all 27 shows
that it is a property of the whole set.

**What is left unmeasured because of this:** the §1 row "Data → destination:
relayed, flood" and both §2 rows about PROOF ("one-shot `reverse_table.take`",
"covered by a repeat of the Data itself"). Their cost is an assumption.

**A related consequence for the matrix itself:** the cell "`LXMF Data (1-1)` →
cost of loss" describes the delivery tick with `min:ack`, and that one IS
executed, but inside `ratchet (0x10)`, not as `lxmf (0x00)`. The row merges two
different packets.

### 3.2. Cause "the scene is shorter than the Link lifecycle": 2 mechanisms

> **✅ CLOSED 2026-08-02 by the scene `link_lifecycle.toml`** (+ `min-sim/tests/
> link_lifecycle_sim.rs`, 5 tests). Layout on the wire: `lrrtt` at 5 005 ms ·
> probe at 370 001 · **echo from the destination at 370 003** · probe without a
> reply at 735 001 · third probe + `Active→Stale` at 1 095 001 · `link_close` at
> **1 100 001**.
>
> **The premise `PKT-F8` was measured by a counterfactual with one lever**: the
> moment the peer leaves. Move it to 100 s (before the first probe) → nobody to
> answer → teardown at **735 001 ms** instead of 1 100 001. The difference is
> exactly one `KEEPALIVE` window: the echo really does refresh `last_inbound`,
> and "with a responding peer the Link does not age at all" stopped being
> reasoning.
>
> **Three nodes, not two, and this is load-bearing:** in a direct pair, the
> destination leaving leaves the sender with no neighbours, its `broadcast` goes
> out with zero recipients and does not reach the wire, so the scene would
> measure silence.

`keepalive (0xFA)`, `link_close (0xFC)` are **zero everywhere, and it cannot be
otherwise**.

`KEEPALIVE = 360 s`, teardown comes after `STALE_TIME + STALE_GRACE = 725 s`
(`link_state.rs:30-42`). The longest scene **with links** is 300 s
(`ble_crowd`, `ble_crowd_pernode`, `ble_sparse`, `churn_direct`). The only
900-second scene (`announce_storm_lora`) does not bring up links at all.

**What is left unmeasured because of this, and it is the most expensive gap on
the list:**

- the whole branch `TickAction::SendKeepalive` → echo `0xFE` → refresh of
  `last_inbound`;
- `TickAction::SendTeardown` → LINKCLOSE → cleanup of `resource_links` and an
  honest `Failed` for unfinished Resources;
- **the premise `PKT-F8`** ("`note_inbound` is refreshed by the keepalive echo,
  so with a responding peer the Link does not age AT ALL and the failure never
  occurred") is reasoning that was never executed;
- **the premise `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`** ("a Link stays in the
  registry for another 725 s after the peer leaves, and the sender has no sign
  of 'it is not there'") is the same.

Cured by a scene of length ≥ 800 s with a live Link and a departed peer. Filed
as `SIM-LINK-LIFECYCLE-SCENE`.

### 3.3. Cause "the mechanism is not on the live path": 4 mechanisms

Here a scene will not help: the mechanism is absent from production, not from
the scenario.

| mechanism | why zero | status |
|---|---|---|
| `preauth` | the PQ-Link has no production call | `PKT-F4`, decided as a design decision |
| `channel (0x0E)` | no crate depends on `min-channel` | `PKT-F13` |
| `link_identify (0xFB)` | sent only when `upload_auth = "identify"`; no scene sets it | cured by `--set`, cheap |
| **`lrrtt (0xFE)`** | **the only call to `build_lrrtt_packet` is inside `PqDispatch::FinishAndEstablish` (`node.rs:6380`), that is, on the DEAD PQ-Link branch** | **new finding, `PKT-F6b`** |

> **✅ `PKT-F6b` CLOSED 2026-08-02.** `note_and_send_link_rtt` is called from
> five initiator establish sites (four classic ones + the PQ one, where the
> inline code was replaced by the same helper). Along the way, **the same class
> of defect one floor down** turned up: three `start_send_*` sites started a
> transfer without refreshing the RTT in the Resource context (`set_rtt`
> happened only on the next watchdog tick), while the fourth,
> `handle_send_secure`, did it. Now all of them do.
>
> **The measured benefit is an honest zero, and this is not an excuse.** Three
> arms, a separate release build for each, 8 scenes × 5 seeds: "without F6b" →
> "F6b, RTT by tick" → "F6b, RTT at transfer creation". **All deltas in
> delivery, p95 and retransmits lie inside the spread of the base arm** (e.g.
> `ble_sparse` p95 118.0 → 145.1 → 111.8 s with a base spread of [64.8..224.3] s;
> delivery 0.060 → 0.053 → 0.053 with a spread of [0.040..0.073]). The only delta
> OUTSIDE the noise is the cost of the LRRTT packets themselves on deterministic
> scenes: `line_conv_L8` +0.55%, `line_lossy_L8` +0.23%, `meet_then_offline`
> +0.45%, `propagation_offline` +0.28%, `triangle3` +0.15% bytes on the wire.
>
> **Hence the honest wording:** the fix restores a mechanism that was declared
> working and did not work, and costs fractions of a percent of airtime; it
> gives no speedup **on the existing scenes**. There is nothing for it to
> speed up: `part_rtx_timeout` with a known RTT drops 6.0 → 1.0 s (the
> `MIN_PART_RTX_TIMEOUT` clamp), and that matters only when parts are lost on a
> long transfer, that is, in a scene that does not exist
> (`SIM-LONG-BODY-SCENE`).
>
> **A side effect surfaced that nobody had decided:** turning LRRTT on by itself
> makes ARQ six times more aggressive on a fast link (6.0 → 1.0 s). While the RTT
> was always unknown, this policy never took effect and so was never measured.
> The measurement above says it is harmless on today's scenes, but the scenes
> able to punish it are exactly the missing ones. Filed as
> `PKT-F6c-arq-aggressiveness-unmeasured`.

**`PKT-F6b` is a correction to §F6 of the matrix.** It says: "LRRTT is sent once
after establish; loss ⇒ RTT stays unknown ⇒ Resource takes a conservative 6 s.
A degradation of speed, not a loss" and "the cost today is zero". The
measurement showed otherwise: LRRTT is **never sent**, because it hangs on the
PQ-Link branch, which is not called (`PKT-F4`). The classic establish, the only
live one, does not send LRRTT. So the link RTT is unknown **always**, not "on
packet loss", and the adaptive timeout in `resource_session.rs` receives no data
at all. The cell "one-shot, loss costs a degradation" describes a mechanism that
is not on the live path.

### 3.4. Cause "the scenes have no Resource large enough": 1 mechanism

> **✅ CLOSED 2026-08-03 by the scene `long_body.toml`** (+ `tests/long_body_sim.rs`,
> 5 tests). `resource_hmu` is executed for the first time: 1 transmission at a
> 32 KB body, 13 at 128 KB; zero at 4 and 16 KB, so the threshold is about where
> it was expected. Measurements and three conclusions are in §7.

> **✅ Executed by a default scene, survey 2026-10-12:** `res_serialize_contention`
> (32 KB body, about 76 parts) sends 2 HMU, the only non-zero cell in 42
> scenes. The cause below is confirmed, not refuted: no other scene sends a
> Resource large enough.

`resource_hmu (0x04)` was zero everywhere. HMU is needed when the hashmap is
exhausted, that is, on large transfers. The largest transfer in the scenes is
part B of the PQ bundle, **12 parts**. The same root as `SIM-LONG-BODY-SCENE`
and `PKT-F3` (§5.1).

### 3.5. Separately: `path_response`, the discrepancy CLOSED 2026-08-10

**Historical record (measurement 2026-08-02):** `path_response (announce 0x0B)`
= 0 everywhere, with `path_request` in 7 scenes. The cause was in the code, not
in the scene: the answer was built by the same `build_self_announce` as the
periodic tick, that is, with `is_path_response = false`; there were no producers
of `true` in the whole tree, only test fixtures.

**Closed by `PATH-RESPONSE-CONTEXT`.** There are now two producers:
`handlers::build_path_response_announce` (answer for its own address) and
`relay::path_answer_from_table` (answer from its own table for someone else's),
and a received `0x0B` is not retransmitted (`AnnounceRelay::PathResponse`, the
analogue of `Transport.py:1872`).

**Measurement on `ble_sparse` (r=60, all_to_one, 5 seeds, median [min..max]):**

| metric | before | after | counterfactual: suppression removed |
|---|---|---|---|
| `ctx.path_response` | 0 | **76** [24..207] | 28 |
| frames per message (ceiling 60) | 40.6 [23.4..50.7] | 40.1 [23.1..47.6] | 42.0 [23.9..51.6] |
| `medium.queue_drops` (ceiling 0) | 0 on all 5 | **0 on all 5** | 0, but **5 on one seed** |

Read it like this: the distinction appeared, the airtime did not get more
expensive, and the suppression arm is needed: without it the zero ceiling on
queue drops is broken on one seed in five. The effect on frames lies inside the
scene's spread, so the proof is not that but the unit pin
`relay::tests::marking_the_answer_breaks_the_free_dedup_suppression`: the
context is part of `compute_packet_hash`, so the former "free suppression" would
not have fired even once after the marking.

**Also uncovered and recorded:** this scene's margin to the ceiling of 60 is
smaller than recorded in `relay_storm_gate.rs` ("17..32, median 26"). On five
seeds today it is 23..51, so the worst seed is within 15% of the ceiling, not a factor of two away.
The gate does not see this: it runs ONE seed (=1), and that one is the calmest
(≈26).

### 3.6. What the simulator lacks as a class: channels (groups existed, closed)

⚠️ **Half of this section was refuted by measurement on 2026-09-01; the original
text claimed that a scene for groups cannot be written.** It justified this with
a grep that gave zero. The same grep today: `scenario_file.rs` has 9 mentions,
`harness.rs` 20, `scenario.rs` 8 (positive control: `announce` in `harness.rs` =
7, so the instrument also reads small live numbers). The zero was correct at the
time of writing and went stale in `d4bdfa5`.

**Groups: closed** (`SIM-GROUP-SCENE`, `d4bdfa5`, 2026-08-23). Exactly two
schedule actions were missing; they exist now: `group_create` and `group_send`
(`scenario_file.rs:796,812`). The scene is `scenarios/group_air_cost.toml`, the
gate and measurement are `tests/group_scene.rs`. The arm asserts that the path
**executes**, not that nothing fails: `created == 4`, `members_added == 3`,
`messages_received == 9` on a lossless link.

**Channels: still absent as a class.** `MSGR-CHANNEL` is closed in the code, but
no scenario key was added for it: `channel` in `scenario_file.rs` has 0
mentions, so the schedule still cannot tell a node "open a channel".

What survived from the original text: group traffic travels with context
`ratchet (0x10)` and is **at the packet level** no different from 1-1. The scene
solves this not by a mark in the packet but by node events (`GroupOutcome`), so
a packet-level discriminator remains as a task.

### 3.7. Outside the simulator's scope: `spool-drain` and DEK unlock

Added 2026-08-23 from the map of `spawn_blocking` calls (instrumentation
`cda44f0`, dump under `MIN_BLOCKING_PROBE=1`). The map gave two zeros out of
seven `node.rs` sites; one of them is analysed here, the second, `stamp-pow`, is
not executed because the scenes have no propagation path.

> ⚠️ **The instrumentation is temporary and is removed after use.** Both backlog
> rows it was created for are closed, so `blocking_probe` and
> `MIN_BLOCKING_PROBE` may no longer be in the tree; **the conclusion of the
> measurement below does not change because of that**. The design of the probe,
> if it has to be repeated: a wrapper over `spawn_blocking` counts calls per
> site and delegates, returning the same `JoinHandle`, and under
> `MIN_BLOCKING_PROBE` it writes a map "site → number of calls" to a file.
>
> The probe's own labels are an example of why the line number is removed below:
> it carried hard-wired coordinates (`"8993 spool-drain"` and six more), and
> **all seven were wrong**, with the divergence from the actual site ranging from
> +592 to +1035 lines (measurement 2026-08-26).

`spool-drain` (`handle_dek_unlock`, search by name; we do not give a line number
here, because it goes stale faster than the document is fixed) gives **0 calls**
in both measured scenes (`ble_sparse`, `ble_crowd`), and this is **not a debt
but a property**:

- **The code is live.** The site lies in `handle_dek_unlock` and fires on
  `NodeCommand::DekUnlock`; the production path is intact: `min-ffi::unlock_dek`
  sends `CoreCommand::DekUnlock`, and `node_loop` intercepts it before the
  general dispatcher (`if let NodeCommand::DekUnlock` in `node.rs`, search by
  name). This is the Android Keystore unlock path. Again we give no line
  numbers: the earlier ones (`min-ffi:4503`, `node.rs:4151`) diverged on
  2026-08-26 from the actual sites by +23 and +732.
- **A scene cannot get here.** No scene locks or unlocks the DEK: there is no
  Keystore as a concept in the simulator. The zero means "out of scope", not
  "the scene was forgotten", and creates no debt.
- **The inner logic is covered, the wrapper deliberately is not.**
  `drain_inbound_spool_sync` is run directly by two unit tests
  (`drain_inbound_spool_moves_to_inbox_and_clears`,
  `drain_large_spool_preserves_order_no_panic`), and the decision not to test the
  blocking wrapper is recorded on the spot (`node.rs:15570-15573`): it is thin,
  needs a tokio runtime, and does not change the drain semantics.

The distinction "out of scope" / "not covered" is not pedantry here: the second
wording would have put a row in the backlog that turned out empty on review.

---

## 4. Health measurements (5 seeds, median and spread)

`run_campaign --seeds 5`, seeds 1..5 for all scenes (NOT the scenario's "native"
seed, so the numbers are not directly comparable to earlier track measurements,
which were taken on seeds 9..13).

> ⚠️ **THE `p50`/`p95` COLUMNS BELOW ARE NOT REFERENCE MATERIAL**
> (`SIM-GATE-LOAD-SENSITIVITY`, measurement 2026-08-06, 132 runs of `ble_crowd`
> N=5). Delivery, "silent losses" and occupancy are reference: they reproduce.
>
> With a FIXED seed and on a quiet machine, the `p95` of this scene wanders
> 6.3–48.4 s. The instrument is sound: there is no rewind of the virtual clock
> across unfinished blocking work (a direct probe gives 0 ns over ~24 000
> junctions), and the machine-load axis gives nothing (2×2 on 72 runs,
> `p = 0.97`). The cause is the shape of the quantity itself: **`p95` sits on the
> 30-second wall** `PQ_BUNDLE_PULL_TTL`, and which side of it the 95th percentile
> falls on is decided by the counter `node.pq_pull_timeout_handshake` (median
> `p95` by it: 0 → 31.0 s, 1 → 32.0 s, 2 → 34.0 s, 3 → 35.0 s, 4 → 38.0 s,
> 5 → 48.4 s). The counter itself takes 0..5 on one seed: the run is not
> byte-deterministic (`SIM-DET-RNG`), and `transport.lost` (±13%) and
> `bytes_on_wire` (±11%) wander there too.
>
> **Rule for reading the table.** A value in units and tens of milliseconds is
> under the wall and reproducible (`p50` of `ble_crowd` = 39 ms in all 132 runs,
> to the millisecond). A value in tens of seconds is "how many TTL walls were
> converted to time"; what should be published is the wall counter, not the
> percentile. The rows `churn_*`, `chat_then_peer_left`, `propagation_offline`,
> `meet_then_offline`, `lossy_sweep`, `ble_crowd`, `ble_sparse` are affected
> entirely in the latency columns.

| scene | delivery (median) | p50 | p95 | silent losses | occupancy |
|---|---|---|---|---|---|
| `triangle3` | **1.000** [1.000..1.000] | 10 ms | 10 ms | 0 | — |
| `ring5_static` | **1.000** | 20 ms | 20 ms | 0 | — |
| `churn_ring5` | **1.000** | 20 ms | 30 ms | 0 | — |
| `line_convergence` | **1.000** | 70 ms | 2.3 s | 0 | — |
| `line_conv_L8` | **1.000** | 70 ms | 2.3 s | 0 | — |
| `line_conv_L12` | **1.000** | 110 ms | 2.9 s | 0 | — |
| `line_lossy_L8` | **1.000** | 70 ms | 0.3 s | 0 | — |
| `churn_cold` | **1.000** | 40 ms | 50.8 s | 0 | — |
| `churn_direct` | **1.000** | 40 ms | 56.0 s | 0 | — |
| `churn_single` | **1.000** | 58.8 s | 58.8 s | 0 | — |
| `chat_then_peer_left` | **1.000** | 251 ms | 48.0 s | 0 | — |
| `propagation_offline` | **1.000** | 57.0 s | 57.0 s | 0 | — |
| `meet_then_offline` | **1.000** | 60.0 s | 60.0 s | 0 | — |
| `scale_probe_mesh` | **1.000** | 1.8 s | 1.8 s | 0 | — |
| `ble_secure_1_1` | **1.000** | 34 ms | 10.0 s | 0 | — |
| `lossy_sweep` | 0.983 [0.900..1.000] | 10.3 s | 38.3 s | 1 | — |
| `ble_crowd` | 0.993 [0.987..0.997] | 39 ms | 37.1 s | 2 | 7.0% |
| `ble_sparse` | **0.053** [0.030..0.077] | 33.1 s | 95.3 s | 284 | 7.9% |
| `scale_probe_ring` | **0.000** [0.000..0.008] | 1.8 s | 1.8 s | 120 | — |

**The two bottom rows must not be read as "the network is broken".**

- `scale_probe_ring` is a **capacity probe, not a reliability scene**: 400 nodes
  in a ring, random pairs, so a typical path is ~100 hops with `duration_ms`
  120 s. The zero delivery is built into the setup; the scene measures CPU and
  memory per node (file header). **Its `delivery_ratio` in the summary table is a
  trap**, and it is the first candidate for a fix: probes should be marked in
  TOML with a flag "delivery is not a metric", otherwise any "all scenes"
  campaign will look like a failure.
- `ble_sparse` is here at the **default `radius_m = 60`**, not at r=30, at which
  the `PKT-F1`/`PKT-F16` numbers (0.080–0.093) were taken. This is a DIFFERENT
  point of the curve, and the two cannot be compared directly. The scene itself
  is airtime-bound: the channel is busy, and delivery is limited by the air, not
  by time.

Everything else is **1.000 or ≥0.98**. The p95 tails of tens of seconds in
`churn_*`/`chat_then_peer_left`/`propagation_offline` are the cost of waiting
(the peer returning, the establish TTL, the offline arm), not of loss. The
conclusion "this is waiting, not loss" is confirmed and strengthened by the
2026-08-06 measurement: the tail is literally the counter of expired TTLs
converted to seconds. But for that very reason the concrete tail values from the
table must not be cited: from run to run the percentile jumps across a whole
wall.

### 4.1. Four radio scenes run WITHOUT a medium model, and the runner shouts about it

> **✅ CLOSED 2026-08-02 (`SIM-RADIO-WITHOUT-MEDIUM`).** `[medium]` was added to
> all four; the predicate "radio preset" moved from inline code to
> `LinkModel::is_radio()`, and the gate `min-sim/tests/scenarios_gate.rs` now
> stands on it too (counterfactual checked: removing `[medium]` from any radio
> scene fails the test with its name). **The rule this fixes in place: a property
> of the SET is guarded by a test, not by a message on stderr.**
>
> Measurement before → after (5 seeds, medians). "no instr." = the metric did not
> exist, it was not zero:
>
> | scene | metric | without `[medium]` | with `[medium]` |
> |---|---|---|---|
> | `announce_storm` | collisions | **no instr.** | ⚠️ withdrawn, see below |
> | | losses | 43 | **1139** |
> | | occupancy | no instr. | 0.11% |
> | `announce_storm_lora` | collisions | no instr. | **0.0%** |
> | | occupancy | no instr. | **0.69%** |
> | `ble_secure_1_1` | p50 / p95 | 34 / 10 034 ms | 46 / **5 040** ms |
> | | occupancy | no instr. | 0.45% |
> | `ble_pq_overhead` | all | unchanged | occupancy 0.13% |
>
> **`announce_storm`: the scene showed the storm for the first time.** Receptions
> die in collisions at an occupancy of 0.11%: this is **not bandwidth but
> simultaneity**. 20 nodes announce on a shared 5-second cycle and jam each
> other. The earlier version of the scene could not show this by construction,
> and its question ("how does bytes_on_wire grow with N") measured only bytes.
>
> ⚠️ **The number "collisions 24.3%" was WITHDRAWN 2026-09-01
> (`SIM-COLLISIONS-ARE-A-CLOCK-TICK-ARTIFACT`): it was a function of the
> granularity of the virtual clock, not of the CSMA model.** The `wifi_adhoc`
> medium preset has `slot_us = 9`, `cw_min = 16`, so the whole initial contention
> window is at most 15 × 9 = 135 µs, while tokio under `start_paused` moves time
> in whole milliseconds. Measurement: sub-millisecond backoffs collapse into
> exactly **two** distinguishable start moments ("zero draw" and "tick") instead
> of sixteen, with 15 draws out of 16 landing in the late one
> (`min-sim/src/clock.rs`, `quantises_sub_millisecond_sleeps`). A sweep over
> `slot_us` on the same scene: **9 (shipped) → 1192 collisions (rate 0.2635)**,
> 90 → **0**, 900 → 0, 9000 → 0 with unchanged frames 240/241 and airtime
> 65/66 ms. This is a cliff, not a curve: a window ten times wider would reduce
> collisions about tenfold, not to zero.
>
> **What was done about it.** The medium model now declares its own
> unrepresentability: `MediumModel::contention_below_clock_tick()`, the field
> `contention_below_clock_tick` in `MediumReport` (that is, in `summary.json`),
> and a `run_scenario` warning **on stdout**. The neighbouring row
> `announce_storm_lora | collisions | 0.0%` is **correct and stays**: for `lora`
> (`slot_us = 10_000`) and for `ble` (`625`) the window crosses the millisecond
> boundary. The remainder of the backlog row is an air schedule on its own µs
> clock; until it is done, `wifi_adhoc` collisions must not be cited.
>
> **TASK-783 (2026-12-15): the air schedule is in µs, the flag is gone.** The
> transmitter adds its back-off to the frame's start in microseconds instead
> of sleeping it on the clock. `announce_storm` at `slot_us` 9 / 90 / 900:
> collisions 0 / 0 / 0, waiting 20 / 176 / 1746 ms — the back-off now scales
> with the slot below the tick, where it used to collapse onto it. The
> predicate, the `summary.json` field and the runner's warning were removed:
> they named a cliff that no longer exists and warned on every `wifi_adhoc`
> run. The guarantee lives in
> `net::medium_tests::burst_air_time_follows_the_bitrate_not_the_clock_tick`.
>
> **`announce_storm_lora` refutes half of `SIM-FIND-7` by measurement, not by
> reasoning.** "LoRa is completely dead" was measured on a 5.4-kilobyte announce
> AND on infinite air. On today's 187-byte business card with a finite channel:
> occupancy **0.69%**, collisions **0**, losses 4 → 3. LoRa is alive.
>
> **`ble_secure_1_1`: the old conclusion held, but the cause is different.**
> Occupancy 0.45%, collisions zero ⇒ the air was never the bottleneck in this
> scene, and the headline of `SIM-FIND-13-S4` ("×6.6") rested not on saving
> airtime, as claimed, but on the number of rounds and on the TTL no longer
> killing a live transfer. Meanwhile p95 is bimodal (spread [64..10 054] ms):
> whether a fragment loss was hit or not.
>
> **On 2026-08-06 this bimodality turned out to be a general property, not a
> property of the scene** (`SIM-GATE-LOAD-SENSITIVITY`): any `p95` in min-sim that
> lies behind a protocol wall (`PQ_BUNDLE_PULL_TTL` / `SECURE_SEND_ESTABLISH_TTL`,
> both 30 s) is "hit / not hit", and with a fixed seed it jumps across a whole
> wall. So the `p50 / p95` row in the table above must not be cited; in it,
> occupancy and collisions are reference.

The "occupancy" column is empty for all but `ble_crowd` and `ble_sparse`, and
this is not a gap in the table: **`[medium]` is present in exactly three scenes
out of 27** (`ble_crowd`, `ble_crowd_pernode`, `ble_sparse`). The other radio
presets run with infinite channel capacity:

| scene | preset | `[medium]` |
|---|---|---|
| `ble_secure_1_1` | `ble` | **none** |
| `ble_pq_overhead` | `ble` | **none** |
| `announce_storm` | `wifi_adhoc` | **none** |
| `announce_storm_lora` | `lora` | **none** |

`run_scenario` prints on each of them: "WARNING: radio preset without a
`[medium]` section — the air in the model is infinite (no airtime/CSMA/
collisions/queue). Delays and delivery do not reflect load; capacity figures are
unreliable". So the warning works and was correct all along; nobody just read it
(it goes to stderr, and the measurements were taken from stdout).

**Why this matters more than it looks:** `ble_secure_1_1` is the scene on which
the headline figure of the `SIM-FIND-13-S4` track was taken ("p95 of first
contact 35.0 → 5.3 s, ×6.6"). Splitting the bundle saves **airtime**, and it was
measured on a channel where airtime is infinite. The delta itself is most likely
intact (it is about the number of rounds and the TTL, not about occupancy), but
this was not checked.
**A second blow to the same figure, 2026-08-06 (`SIM-GATE-LOAD-SENSITIVITY`):**
35.0 s and 5.3 s are "one `PQ_BUNDLE_PULL_TTL` wall" and "none", and the
percentile moves between them without any change, with the same seed. The
headline in latency form is **withdrawn**; the same delta in counter form ("pull
attempts 4 → 2, deaths mid-transfer 2 → 0") is not affected by the measurement
and stays a reference. Filed as `SIM-RADIO-WITHOUT-MEDIUM`: either add `[medium]`
to the four scenes and re-measure, or state explicitly in the header of each
that it measures the protocol, not capacity.

---

## 5. Verdicts on the three conditional items

### 5.1. `PKT-F3` (the Resource window is not adaptive): **premise refuted, item reformulated**

It was recorded: "today a bundle = 17 parts and hits the window ceiling of 10;
after splitting there are 5 parts, and the ceiling stops binding".

**The ceiling did not bind even BEFORE the split.** The window starts at
`WINDOW = 4` and grows by one per completed round (`receiver.rs:393-397`), so
rounds cover 4, 5, 6, 7… parts cumulatively. The window would reach the ceiling
`WINDOW_MAX_SLOW = 10` only on a transfer of **≥ 40 parts** (4+5+6+7+8+9 = 39),
that is, ≥ 17 KB at `SDU = 431`. A monolithic bundle of 17 parts gave a window
peak of 7.

The measurement agrees: **the number of REQ per transfer is ≤ 2.8 in all 27
scenes** (originated count; minimum 2.0 on `propagation_offline`). Parts per
transfer: 5 (part A) and 12 (part B), exactly `ceil(1964/431)` and
`ceil(4963/431)`.

**New wording of the item:** the window ceiling binds only on transfers of
≥ 40 parts, and today there is exactly one such class in production: **a long
1-1 body and attachments via secure-Resource** (`PKT-F12-mtu-policy`, up to
1 MiB). A 200 KB attachment = 475 parts: with a ceiling of 10 that is ~50 rounds
against ~28 for RNS with `WINDOW_MAX_FAST = 75`. **But no scene executes this**,
which is the same gap `SIM-LONG-BODY-SCENE`. So `PKT-F3` is not "take / do not
take by measurement" but **blocked by a scene**: until one exists, there is
nothing to measure.

> **Added 2026-08-23: the item is closed by code, not by a scene.** Window
> adaptation was ported verbatim from the reference: `rate_adapt_window_max`
> (`min-resource/src/receiver.rs:539`, a mirror of `Resource.py:905-924`): a
> threshold of fast rounds raises the ceiling to `WINDOW_MAX_FAST = 75`, a very
> slow link lowers it to `WINDOW_MAX_VERY_SLOW = 4`, plus window shrinking on
> loss (`shrink_window_on_loss`, `:589`); without it, raising the ceiling would
> be removing a safeguard. Tests are in `min-resource/tests/window_scaling.rs`.
> The conclusion above ("nothing to measure with") stays true about the SCENE:
> the gain on a long body in the simulator is still not measured, only the
> mechanics themselves are.

### 5.2. `SIM-FIND-11` (collapse of the announce radius): **closed, remove the row**

The `ANNOUNCE-A5` measurement is already recorded in the body of the item
itself: a 187 B business card = 2 BLE fragments instead of 39, the share of
announce in the air 26% → 0.2–0.6%, "`SIM-FIND-11` itself (the radius collapse)
is lifted". The announce track is declared exhausted (`ANNOUNCE-A7`). The real
premise of the item, a 31-fragment business card, does not exist.

**Other** questions remained under the row (decisions #2 and #4: ML-DSA on the
slim announce, priority of digest sync). They are not about the radius and must
live under their own name, otherwise the row stays "open" forever.

### 5.3. `SIM-FIND-7` (fat PQ announce): **one half of two is closed**

- **The half "an announce of ~5.4 KB kills LoRa" is dead** for the same reason
  as §5.2: a business card of that size does not exist.
- **The half "the 2% limiter is calibrated to a hardcoded `capacity_bps` =
  1 Mbit/s" is ALIVE**, confirmed by the code: `DEFAULT_ANNOUNCE_CAPACITY_BPS =
  1_000_000` (`config.rs:26`), and no caller passes the real interface bandwidth
  (`announce_rate.rs:30-42` already records this as an open carry). On LoRa the
  allowed 2% = 20 kbit/s is **four times wider than the whole channel
  bandwidth** (5 kbit/s), so exactly where the limiter is needed, it limits
  nothing.

**The item must be split:** close `SIM-FIND-7`, and file the live half under its
own name `ANNOUNCE-CAP-BANDWIDTH` (closed by access to the bandwidth from
`min_transport::Transport`, a cross-crate change).

**Related, found during checking:** `AnnounceRateLimiter` counts its window by
`std::time::Instant` (real time), while the scene lives on virtual clocks. In a
run of 300 virtual seconds that fits in a few seconds of CPU, the limiter window
does **not expire at all**, so its behaviour in the simulator is an artifact of
the model, not a property of the protocol. Today this affects nothing (the
limiter does not fire), but any measurement where it does fire will be
unreliable. Filed as `SIM-ANNOUNCE-LIMITER-WALLCLOCK`.

---

## 6. What was filed in the tracker

- ~~`SIM-LINK-LIFECYCLE-SCENE`~~ **CLOSED 2026-08-02**: `link_lifecycle.toml`
  + 5 tests (§3.2).
- ~~`PKT-F6b-lrrtt-on-dead-path`~~ **CLOSED 2026-08-02** (§3.3); benefit is zero
  within the spread, cost is fractions of a percent of airtime, both measured.
- ~~`PKT-F6c-arq-aggressiveness-unmeasured`~~: **there is no such row among open
  tasks (checked 2026-08-23)**: the policy now takes effect. `part_rtx_timeout`
  became a field and survives the retry path (`receiver.rs:783,794,803`, guard
  `measured_rtt_survives_the_retry_path`). What stayed unmeasured is not the
  policy but its COST on a scene, and that is already `SIM-LONG-BODY-SCENE`, not
  a separate row.
- ~~`SIM-GROUP-SCENE`~~ **CLOSED 2026-08-23** (`d4bdfa5`): scene
  `group_air_cost.toml` + 2 tests (§3.6). The row was kept active here even after
  the fix, and the reconciliation against it created the task anew **twice**, the
  second time a day after its own closure. What remains is not the group but the
  channel: `MSGR-CHANNEL` has no scenario key (§3.6).
- `SIM-OPPORTUNISTIC-SCENE`: the opportunistic path + PROOF are not executed
  (§3.1).
- ~~`SIM-PROBE-NOT-A-RELIABILITY-SCENE`~~ **CLOSED 2026-08-22**: both capacity
  probes have `delivery_is_metric = false` in TOML
  (`scale_probe_mesh.toml:26`, `scale_probe_ring.toml:27`), and the campaign
  prints `e2e.delivery_not_a_metric` instead of delivery.
- ~~`SIM-RADIO-WITHOUT-MEDIUM`~~ **CLOSED 2026-08-02**: `[medium]` on all four
  + the gate `scenarios_gate.rs` (§4.1).
- `ANNOUNCE-CAP-BANDWIDTH`: the live half of `SIM-FIND-7` (§5.3).
- ~~`SIM-ANNOUNCE-LIMITER-WALLCLOCK`~~ **CLOSED 2026-08-23: the premise was
  refuted.** The type `std::time::Instant` is only the form of the notation; the
  value at all five call sites comes from `clock.now()`, so the scale is virtual.
  The conclusion had been drawn from the type, not from the source of the value.
- ~~`PATH-RESPONSE-CONTEXT-UNUSED`~~: closed 2026-08-10 (§3.5).

> The list above is a **provenance note**, not a source of status. Open or
> closed is decided only by the tracker (GitHub Issues, after the repository is
> published); this file catches up with it.

Closed by this document: `SIM-FIND-11`, `SIM-FIND-7` (split), `PKT-F3` moved to
"blocked by `SIM-LONG-BODY-SCENE`".

---

## 7. `SIM-LONG-BODY-SCENE`: what the long-body scene showed (2026-08-03)

`crates/min-sim/scenarios/long_body.toml`: BLE + `[medium]`, 2 nodes, `p_frag` = 0.02,
`known_peers` is seeded (otherwise the parts of the PQ bundle would land in the
same Resource counters as the body parts, and "secure-Resource is executed"
would become unverifiable).

### 7.1. Dense cadence gives a false ceiling: it is NOT the body limit

At the default `period_ms` = 15 s delivery falls: 1.000 (4 and 16 KB) → **0.750**
(32 KB) → **0.417** (64 KB), and the losses are **silent** (`failed = 0`). It
looks like "a long body does not work". It is a queue overflow: p50 of a single
32 KB transfer ≈ 33 s with a send every 15 s.

**With a single send everything arrives, up to 128 KB, ratio = 1.000 on 5
seeds.** It is mandatory to separate these two questions, otherwise a conclusion
about size will be drawn from a measurement about load. Both modes are pinned by
tests (`single_large_body_arrives_and_exercises_hashmap_update` versus
`dense_cadence_is_what_breaks_large_bodies_not_their_size`). Since TASK-437
(2026-10-21) the dense arm is no longer overloaded and the second test is
`a_dense_cadence_of_large_bodies_gets_through`; see the header of
`crates/min-sim/tests/long_body_sim.rs`.

### 7.2. The airtime cost of a long body is from ×3 to ×7 its size

Single send, 5 seeds, median bytes on the wire:

| body | bytes on the wire | relative to body | ideal (`ceil(B/431)` parts × ~470 B) |
|---|---|---|---|
| 32 KB | 131 456 | **×4.0** | ×1.1 |
| 64 KB | 218 352 | **×3.3** | ×1.1 |
| 128 KB | 903 465 | **×6.9** | ×1.1 |

The mechanism is visible in the counters: `resource_adv` grows 1 → 2 → 4 → 10
with size, and with it `resource_rcl` (cancel by the sender) 0 → 1 → 3 → 8. That
is, the transfer is **restarted entirely** several times, and pays for it in
airtime.

### 7.3. `PKT-F3` confirmed as real, but secondary

The counterfactual is a separate release build with `WINDOW_MAX_SLOW` 10 → 75
(the value of `WINDOW_MAX_FAST` in RNS), the same scene, the same 5 seeds:

| body | bytes: window 10 → 75 | p50 | `res_rtx` |
|---|---|---|---|
| 32 KB | 131 456 → 116 267 | 17.3 → 17.3 s | 40 → 40 |
| 64 KB | 218 352 → 197 510 | 30.7 → 30.5 s | 67 → 65 |
| 128 KB | 903 465 → **728 403** | 96.1 → **79.3** s | 235 → **153** |

**The direction is stable across all three points** (bytes −10…−19%,
retransmits −35% at 128 KB), **but all intervals overlap** ([592..978] against
[453..1086] at 128 KB). On 5 seeds this is not proof but a consistent sign. The
main point is that the window explains only a fifth of the overhead: even with
window 75, 128 KB costs ×5.6.

### 7.4. Two hypotheses about the cause of the restarts are REFUTED

1. **"The receiver exhausts `MAX_RETRIES` = 16 on a long transfer"** is wrong
   by the code: `tick_retries` is reset on ANY progress (`receiver.rs:544`), so
   it is a counter of consecutive empty windows, not a per-transfer budget.
   Rounds do not spend it.
2. **"The delivery tick resends the message on top of an ongoing transfer"**:
   the hypothesis was concrete (`unacked_deadline_secs` = 30 s with p50 of
   128 KB ≈ 96 s) and was **refuted by measurement**: a separate build with a
   300 s deadline gives 903 → 775 KB with spreads [592..978] and [638..973], p50
   96 → 82 s. At 64 KB the arm is even worse than the base (218 → 232 KB). The
   cause is not here.

**The remainder is filed as `PKT-F20-resource-restart-cost`**: find out what
exactly sends `RESOURCE_RCL` on a large transfer (the sender's budget?
`MAX_ADV_RETRIES`? the collision-retry ADV?), and measure that on the already
existing scene.
