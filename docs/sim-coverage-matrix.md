# Coverage: mechanism × scene

Which mechanisms of the protocol the simulator's scenes really run. An empty cell
is a checkable answer, not an impression: without this table a mechanism that no
scene touches looks exactly like one that is tested.

`scripts/check-sim-coverage.py` runs every scene and fails if a cell declared zero
here turns out not to be zero. Run it before citing the table and before a
release (`scripts/gate.sh sim-coverage`).

**A new scene or a new packet type gets a row or a column here before merge.** A
cell left empty on purpose carries its reason.

## 1. How "the mechanism is executed" is measured

By the `context` byte in the packet header, which is in the clear: no decryption,
no change on the wire.

- `summary.transport.tx_by_ctx` — how many **transmissions** of each mechanism went
  on air. Counted once per transmission, not per recipient: a broadcast is 1.
- `summary.transport.tx_relayed_by_ctx` — how many of those were relayed
  (`hops > 0`).

They are counted **before loss is drawn**: the question is whether the scene
executes the mechanism, not whether the packet arrived. The bytes are pinned by
the test `data_context_bytes_map_to_mechanisms` with literals, not with the
constants that the mapping itself uses.

## 2. Coverage table

Survey of 2026-10-12: 42 scenes of `crates/min-sim/scenarios/*.toml`, one run each
(`--trace off`). Three scenes added since are not in it: `life_concert`,
`life_train`, `life_village`.

One run is enough to say that a mechanism **is** executed. It is weak evidence that
one never is, so every zero below also has a reason in the code. Between two surveys
compare the fact of execution, not the magnitude: the counts wander between runs.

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

Four cells are zero, each for a reason:

| mechanism | why no scene runs it |
|---|---|
| LINKIDENTIFY `0xFB` | sent only with `upload_auth = "identify"`; no scene sets it, tests do (`propagation_sim.rs`, `mailbox_sim.rs`) |
| Channel `0x0E` | `min-node` can carry it on a Link, no feature opens one yet |
| PreauthFragment | belongs to the post-quantum handshake that the product does not call: a Link is upgraded after the ordinary one instead (`docs/spec/link-pq-upgrade.md`) |
| Failed to parse | a control of the instrument: no packet type on air that the table would silently miss |

"Data with unknown context" merges every context the table has no row for (`0x09`,
`0x0A`, `0x12`, `0x14`).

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
