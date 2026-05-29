# Min — Roadmap

Privacy-first mesh-мессенджер для устойчивости к интернет-шатдаунам. Архитектура зафиксирована в `mesh-messenger-architecture-final.md` и `threat-model-and-defense-layers.md`.

> Статус-легенда: ✅ закрыто · 🔄 частично · ⬜ не начато. Детальный сток —
> `STATUS.md`; backlog/наблюдения — `IMPROVEMENTS.md`; gap vs RNS —
> `plans/reticulum-gap-analysis.md`.

## Zero-Beechat policy (сквозное)

Min не использует ни одной зависимости от BeechatNetworkSystemsLtd: `reticulum` (crate), `Reticulum-rs`, `kaonic-*`, `rns-vpn-rs`, `rns-tun-rs`. Beechat поставляет mesh-радио (Kaonic) для tactical/military применений; Min — гражданский мессенджер. Reticulum как **протокол** (Public Domain с 2016) реализуется нами самостоятельно по `python-rns` (markqvist) как референс. PR в upstream Reticulum-rs не отправляются.

## Шаги — сделано

| Шаг | Scope | Статус |
|---|---|---|
| **1a** | `min-identity` — Ed25519 + X25519 + identity/destination hashing | ✅ |
| **1b** | `min-packet` — Announce wire-format + HDLC framing | ✅ |
| **1c** | `min-transport` + `min-cli` — TCP-клиент, interop с python rnsd | ✅ |
| **2** | Data/Proof packets + Token encryption + Path table + LXMF minimal + persistent identity | ✅ |
| **3** | TCPServerInterface + AutoInterface + Link layer + Transport routing | ✅ |
| **3e** | transport-mode `off/auto/on` + `config.toml` + transport hygiene (G1-G4) | ✅ |
| **3f** | App persistence: Outbox/Inbox SQLite + PROOF receipts (G5) + `known_destinations` cache (G16) | ✅ |
| **4** | UniFFI + Android skeleton + **IFAC** (network_name+passphrase) + Reticulum config | ✅ byte-exact + live-rnsd interop |
| **4.5** | LXMF Propagation Node MVP — store-and-forward, client→node push + pull | ✅ Rust + Android настройки |
| **5** | Compose UI 1-on-1 chat — типографика/density, dark-theme, send-status честность | ✅ on-device verified |
| **5.x** | Видимые UX-слайсы: NEW-CHAT-1, CONN-STATUS-1, UX-B contact-persistence, UX-C QR-scanner | ✅ on-device verified |
| **5.6** | Foreground service / фоновый приём — MinService FGS + MSGR-NOTIFY N1 (`340f6ab`) | ✅ |
| **SEC-2** | LXMF propagation stamp-PoW анти-спам (gate под `enforce_stamps`) | ✅ byte-exact vs python-LXMF |
| **R6 / SEC-1** | Key-at-rest: Tier-1 identity-files + Tier-2 messages.db + Tier-3 v1 prefs | ✅ on-device proven |
| **7a (Channel/Buffer foundation)** | `min-channel` + `min-packet::channel`/lrrtt/buffer — sans-io codec+SM (S1+S2+S3a+S4 all closed) | ✅ byte-exact vs python-rns 1.2.5 |
| **7+ (Resource)** | `min-resource` R0+R1a/b+R2+R3 + R4a-pre/R4a/R4b-wire/R4b-ffi/R4c/R4d/R4b-integ — file-transfer end-to-end (2-node loopback-TCP) | ✅ byte-exact vs python-rns; UX P1+P2 |
| **6 BLE** | S0–S6a + S2.5 + S6a-runtime + S7 (dual-transport BLE+Wi-Fi single button) — engine, FFI, UI, emulator-smoke | ✅ (S6b = физ-2-устр. carry) |
| **C-track wire-revision** | C-S1a/b external wrapper + C-S2a/b SEC-3 propagation envelope + C-S3a/b/c+d SEC-8 replay + C-S4 SEC-16 IFAC re-design | ✅ end-to-end |
| **A-track RATCHET-1** | A-S1..A-S4d: openmls 1:1+N>2 + PQXDH(X25519+ML-KEM-768) + identity-binding + wire-codec + handshake-SM + min-node integ + Android Lock-shield UI | ✅ workspace+clippy 0w + 2-node TCP gate |
| **MSGR-EPHEMERAL** | E1+E2+E3 — disappearing messages (sealed-prefs UI + LXMF-wire `min:ttl_s` byte-exact + bubble Clock-метка) | ✅ on-device verified |
| **MSGR-REPLY** | R1+R2+R3 — quoted-цитаты (LXMF-wire `min:reply` + Compose long-press→DropdownMenu + bubble quoted-блок) | ✅ on-device verified |
| **MSGR-ATTACH / MSGR-FILE** | R4c image-picker + R4d file-picker (LXMF `FIELD_IMAGE 0x06` / `FIELD_FILE_ATTACHMENTS 0x05` byte-exact) + MSGR-ATTACH-progress receiver-bar (rhash plumbing through ResourceRouteOutcome→LxmfOutcome→NodeEvent::LxmfReceived→ChatMsg, 8757df8 2026-05-28) | ✅ on-device verified |
| **MSGR-APPLOCK** | A1+A2+A3+A4 — PBKDF2 PIN + AppLockVault Keystore + LockGateScreen + BiometricPrompt + ProcessLifecycleOwner relock | ✅ on-device verified |
| **MSGR-SCRSEC / MSGR-VERIFY / MSGR-NOTIFY N1/N2/N3** | FLAG_SECURE + Safety-Number + system-lockscreen redaction + deep-link тап + per-sender MessagingStyle | ✅ |
| **IDEXPORT** | base + #1 recovery-password + #3 OR-gate backup envelope (passphrase ИЛИ мнемоника) + share-file SAF/ACTION_SEND | ✅✅ (#2 social = отдельный design) |
| **MSGR-READ / MSGR-REACT / MSGR-BLOCK** | LXMF `fields[0xFD]` meta-msg dispatcher: read-receipt blue ✓✓, reactions emoji-picker+chips, block-list | ✅ on-device verified |
| **MSGR-CHANNEL (roster policy=channel)** | R-S1..R-S4 roster primitive (sealed name+members) + C-S1 owner-only fan-out + C-S2 sender-verify + UI-1..UI-4 (list/scan/feed/persist v11) | ✅ end-to-end |
| **MSGR-GROUP (roster policy=group)** | G-S1 owner-relay (`min:rel_from` wire + forge-protection) + G-S2 leave/remove UI | ✅ end-to-end |
| **Batch A — MSGR-EDITDEL** | B1 schema v12 LWW + B2 wire `min:edit_t/_c` + `min:del_t` + B3 dispatcher + B4 FFI + B5 long-press UI | ✅ end-to-end |
| **Batch B — Android refinements** | MSGR-NOTIFY N2/N3 + SEC-13 hashed identity filename + SEC-17 24-word high-security (Rust+UI) + MSGR-IDEXPORT share-file | ✅ |
| **A-S1-persist (MLS-state survives restart)** | S1 codec + S2 mls_state table CAS-versioned + S3 save-before-send invariant + S4 restart-recovery API | ✅ workspace+clippy 0w |
| **F-group-restart-restore** (GROUP-FS production load-path) | `GroupRegistry::restore_from_store(me, store)` в `node_loop` после `GroupRegistry::new()` — итерирует `mls_group_list_by_cred(credential_pk)` + `decode_entry_blob` + `Session::from_snapshot` → reconstruct active GroupEntry. Skip-policy tombstone/corrupt с warn-log. +4 unit (`c922cf4` 2026-05-28) | ✅ groups survive restart |
| **F5-group-history-ffi** (GROUP-FS cross-restart msgs) | migration 0015 `group_inbox` sealed Tier-2 + persist 3 точки (incoming main/buffered/outgoing) + FFI `group_history` GroupHistoryItem Record + Android `loadGroupHistory` backfill (`c2acae5`+`d1fa46e` 2026-05-28). Schema 14→15 | ✅ end-to-end UX-complete |
| **GROUP-FS F0.5..F12** | per-group MLS state (F0.5) → KeyPackage exchange (F3) → Welcome (F4) → app msgs (F5) → distribution (F6) → Remove+Leave (F8) → rejoin distinction (F9) → admin-block (F10) → QR-invite (F10 S4 = wire+token+UI) → Android UI (F11) → 5-node capstone + welcome golden + member-relay offline-owner (F12) | ✅ полный (~30+ коммитов, parallel-session 2026-05-28) |
| **MSGR-VOICE / MSGR-TYPING** | Opus voice-notes (MediaRecorder M4A/AAC + chip-player) + typing-indicator (meta-LXMF throttled 5s debounce, 8s visibility) | ✅ |
| **Sec batches** | SEC-4/5/7/10/11/13/14/17 (zeroize, unverified-strip, debug-logs, per-source RL, AES-256 type-split, propagation-payload Tier-2, filename-redact, opt-in 24-word incl. Android UI) | ✅ workspace-gate каждый |

## Шаги — остаток (порядок по зависимостям)

| Шаг | Scope | Статус | Оценка |
|---|---|---|---|
| **5.5** | Usability closure: UX-D — `min://`-URI-paste (✅ `3623d9c`) + contact rename (✅ `3623d9c`) + StrongBox-guard (✅ `05075d6`) + UX-D-3 per-message via-relay icon (✅ `f225891`); **contact-delete Rust-track** ✅ 2026-05-29 (S1+S2+S3 = `d330f2c`+`cf4138a`+`dab60bc`) — S4-Android = honest-boundary carry | 🔄 Android carry 2026-05-29 | S4-Android UX осталось |
| **6.5** | G7 `identify()` codec ✅ `cffbc6a` (4 golden vs python-rns; LINKIDENTIFY_CONTEXT=0xFB) + G8 `request()`/`RESPONSE` codec ✅ `e5a3b94` (6+4 golden; REQUEST=0x09/RESPONSE=0x0A). **Закрывает `PROP-WIRE-COMPAT` codec-layer.** Carry [G7/G8-LINK-RECEIVER] — integration в min-node (handlers.rs context dispatch + identify-callback / request_handlers / RESPONSE-via-Resource) | ✅ codec / ⬜ integration | integration: 3-5 дней |
| **S3c** | Real `LinkChannelOutlet` + `CHANNEL_CONTEXT`-arm; разблокирует session-channel TYPING (текущий = meta-LXMF ✅) + session-channel post-channel поверх Link | ⬜ advisor-gated | 3-5 дней |
| **MSGR-GROUP с FS (A-S4-group-wire)** | Forward-secrecy upgrade GROUP поверх MLS (A-S3 ✅, текущий GROUP = owner-relay ✅). 4 decisions: roster↔MLS-group mapping, KeyPackage publication, Welcome bootstrap, fan-out шов | ⬜ design + user-input | 1-2 недели |
| **MSGR-PROFILE** | Avatar/status broadcast (Cluster C — нужен груминг wire-shape: AnnounceReceived app_data vs новый ProfilePacket) | ⬜ груминг | — |
| **MSGR-SEARCH** | Локальный full-text по inbox/outbox (Tier-2 sealed → нужен dec-on-query путь) | ⬜ design | средний |
| **MSGR-MULTIDEV** | Linked devices live-sync — нужен `[A-S4c2-multiple-secure-per-peer]` carry + sync-protocol (Signal pairing / Matrix cross-signing) | ⬜ дизайн-фаза | — |
| **v0.3+** | rnsd-style standalone daemon, I2PInterface, UDPInterface, RNode/LoRa, Tauri 2 Desktop, iOS | ⬜ позднее | — |

> Feasibility-заметки по группам/каналам → `plans/groups-and-channels-feasibility.md`.
> META-SPAM-MVP дизайн → `plans/meta-spam-defense-design.md` (ждёт Q1-Q4 decisions).
> Long-investment-design (A/B/C-tracks) → `plans/long-investment-design.md` (A-track ✅ закрыт; B/C — см. ниже).

## Согласованные batches (execution 2026-05-25)

Раздел фиксирует план обсуждённый в groom-сессии 2026-05-25.

### Batch B ✅ ЗАКРЫТ 2026-05-25
- **MSGR-NOTIFY N2** ✅ deep-link тап (`7529df3`)
- **MSGR-NOTIFY N3** ✅ per-sender MessagingStyle + имя контакта
- **SEC-13** ✅ hashed identity filename + legacy migration (`46a0bc7`)
- **SEC-17** ✅ Rust ЗАКРЫТ — opt-in 24-word high-security identity (`b5a2393`); Android UI = carry
- **MSGR-IDEXPORT share-file** ✅ FileProvider + ACTION_SEND (`12550a0`)
- Pin-коммит: `47bc5b4`

### Batch A — MSGR-EDITDEL ✅ ЗАКРЫТ 2026-05-25
- B1 schema v12 + LWW (`2bb1833`) → B2 wire `min:edit_t/_c` pair + `min:del_t` (`1a81bfb`) → B3 dispatcher (`3718c8c`) → B4 FFI send_edit/_delete + history hydrate (`05d2a27`) → B5 long-press Edit/Delete + Bubble display (`fcd0b1d`)
- Pin-коммит: `c2e3350`
- Carries: MSGR-EDITDEL-MISS-resume (HIT-only сейчас, pathfinder-resume отложен)

### MSGR-CHANNEL ✅ ЗАКРЫТ 2026-05-25 (roster policy=channel, propagation-pull paradigm)
- R-S1..R-S4 roster primitive + invite-codec MRI1 + FFI surface + C-S1 owner-only fan-out + C-S2 sender-verify + UI-1..UI-4 (list/scan/feed/v11 persist)
- Pin-коммит: `14cfef1`
- Carries: channel-post + attach combination (C-S1 без attach)

### MSGR-GROUP ✅ ЗАКРЫТ 2026-05-25 (roster policy=group, owner-relay paradigm)
- G-S1 owner-relay `min:rel_from` wire + forge-protection (`07c8fcf`) + G-S2 leave/remove UI (`1190009`)
- Pin-коммит: `e51a596`
- Carries: `[GROUP-remove-wire]` / `[GROUP-leave-wire]` (peer-notification при удалении/выходе); `rel_from` attribution persistence в `roster_posts` (live-only)
- **Upgrade-путь:** forward-secrecy через MLS (A-S3 ✅) — отдельный трек MSGR-GROUP-FS, нужен `[A-S4-group-wire]` carry

### Defer / large design
- **MSGR-MULTIDEV** — live sync N-устройств (≠ backup handoff — handoff уже работает через IDEXPORT #3). Нужен sync-protocol (Signal pairing / Matrix cross-signing). Отдельный design.
- **MSGR-INCOGNITO** — это privacy-framework (per-permission матрица: кто видит online/typing/read/forward/invite/...). Большой отдельный design-трек, не одна фича.
- **SEC-15 TOFU UI** — отдельный груминг
- **SEC-12 crypto-agility** — отдельная golden-cycle redesign (P3)
- **IDEXPORT #2 social 4-из-7** (Shamir) — отдельная design-фаза

### A-track ✅ полный
A-S3 (MLS group ratchet N>2 members) ✅ ЗАКРЫТ `75e3f9a` 2026-05-24. Goal трека достигнут. Carries `[A-S4c2-multiple-secure-per-peer]` и `[A-S4-group-wire]` остаются — относятся к MSGR-GROUP UX (Cluster E).

### Batch C — Autonomy + Telegram-UX ✅ ЗАКРЫТ 2026-05-29

Coordinator `/batch` из 4 user-задач (actualize docs / autonomous backlog / fix `docs/bugs_cleanups_sec.md` / Telegram-style UX). 10 unit'ов параллельно через isolated worktree-агентов; all merged. Milestone-gate GREEN. Pin-trunk: `a6a484e`.

- **DOCS-1** ✅ `7d71d07` — actualize CONTINUITY/STATUS/ROADMAP/IMPROVEMENTS + register 10 audit-snapshot carries (P0+4×P1+6×P2)
- **SEC-1** ✅ `512c362` — P0 `catch_unwind` вокруг MLS panic (closes `[A-S1-openmls-panic-on-aead-fail]`) + P1 `mls_kicked` owner-check (closes `[F9-kicked-sender-must-be-owner]`)
- **SEC-2** ✅ `b12ae8d` — `BleReassembler::clear_peer` on `PeerDisconnected` (closes `[BUG-NEW-4-bleeasem-leak]`)
- **REFACTOR-1** ✅ `b78083e` — `NodeApi::dispatch_command` helper (22 send-method sites DRY)
- **REFACTOR-2** ✅ `3f46004` — `send_opportunistic` helper в `min-node` (17 sites DRY)
- **REFACTOR-3** ✅ `b9451ba` — Android `launchFfi` extension + `KeystoreMasterKey` helper (DRY ~25 sites)
- **AUTO-1** ✅ `d929f33` — A-S1 S5 2-node loopback persist integ-test (MLS state survives kill+restart; `SessionDesyncDetected` через fingerprint mismatch)
- **UX-bug-1** ✅ `9ea1cba` — `RostersScreen` reload on `state.rostersChangedTick` (фикс «канал пропал из Settings после возврата»)
- **UX-bug-2** ✅ `5d15f16` — persist `pendingCreateNames` через SharedPreferences (5-min TTL) — имя группы не теряется при race UI-close vs `GroupCreated` event
- **UX-unified** ✅ `cd54dfb` + post-merge `a6a484e` — главный `ChatListScreen` показывает combined feed (1:1 + groups + channels); Settings declutter (убраны ROSTERS+GROUPS items); FAB→`NewConversationSheet` bottom-sheet

Carries после batch'а — `[SEC-1-P1-welcome-relay-records-relayer]` P1 (relay-path owner-binding), UX-unified scope-cuts (sort-empty-groups / double rosterList / re-sort already-sorted). Honest-boundary: manual UI smoke остался на авторе.

### Wontfix (подтверждено)
- **MSGR-CALLS** voice/video (LoRa/BLE полоса не тянет)
- **MSGR-LINKPREVIEW** (metadata-leak против privacy-first)

## Security / Infra — ОТКРЫТЫЕ (нужны decisions или design-фаза)

| ID | Scope | Что блокирует | Приоритет |
|---|---|---|---|
| **R7 / OPS-1** | Настоящий off-box remote (bus-factor); сейчас только локально + интерим-bundle. Push = ask-first | bus-factor risk | P1 |
| **SEC-12** | Crypto-agility — wire `algo-tag` (golden-cycle redesign); detail в `IMPROVEMENTS.md §5` | future cipher-rotation | P3 |
| **SEC-15** | TOFU UI — дизайн-выбор «новый ключ» (banner / modal / chat-event) | UX-decision | P3 |
| **SEC-17 UI** | Android-UI слой для 24-word high-security identity (Rust ✅ `b5a2393`; нужен carry-flow generate/restore) | UX | P2 |
| **SEC-1c v2** | `KEY_LAST_ADDR` / `KEY_PROP_NODE` sealing (имена ключей в `.xml` всё ещё видны; sealed только значения) | dev-decision (counter-argument записан) | P3 |
| **META-SPAM-MVP** | OPEN/анонимный admission, `enforce_stamps`/rate-limit/forward-TTL — 4 decisions Q1-Q4 | анонимные ingress | P1 (when groups public) |
| **IDEXPORT #2** | Social 4-из-7 (Shamir-secret-sharing recovery arm) — отдельная design-фаза | UX-decision (кто доверенные lebenspartner) | P2 |

## Technical carries (планируется автономно по мере)

| ID | Scope | Origin | Размер |
|---|---|---|---|
| **MSGR-REPLY-persist** | ✅ ЗАКРЫТ (verify-first 2026-05-28: уже было закрыто end-to-end до этой сессии — migration 0007 + outbox/inbox sealing + handlers.rs setters + min-ffi HistoryItem.reply_quote + NodeViewModel:498 + Bubble.kt). User-A-список содержал stale carry. | R3 carry | done (stale entry) |
| **MSGR-ATTACH-progress** | ✅ ЗАКРЫТ 2026-05-28 (`8757df8`) — receiver-bar через 4-уровневый rhash plumbing (ResourceRouteOutcome→LxmfOutcome→NodeEvent::LxmfReceived→ChatMsg); симметричный sender/receiver progress bar в Bubble.kt | R4c carry | done |
| **F-group-restart-restore** | ✅ ЗАКРЫТ 2026-05-28 (`c922cf4`) — `GroupRegistry::restore_from_store` в `node_loop` после `GroupRegistry::new()`; skip-tombstone/corrupt policy; +4 unit. Groups переживают рестарт. | F8 S1 carry | done |
| **F5-group-history-ffi** | ✅ ЗАКРЫТ 2026-05-28 (`c2acae5`+`d1fa46e`) — migration 0015 group_inbox sealed Tier-2 + persist 3 точки в min-node + FFI `group_history` + Android `loadGroupHistory` backfill. End-to-end. | F5+F8 carry | done |
| **NOTE-LINT-STRONGBOX-NEWAPI** | ✅ ЗАКРЫТ 2026-05-28 (`05075d6`) — SDK_INT≥P guard в IdentityDek/PrefSealer mirror AppLockVault. lint 5→3 errors. | carry с 2026-05-18 | done |
| **MSGR-NOTIFY-lock-redaction** | ✅ ЗАКРЫТ 2026-05-18 (`5d3be4b`). Conditional notification-content при `vault.isEnabled() && !unlocked.value` → generic «новые сообщения» (MinService.kt:451-453). Verify ledger entry 2026-05-25 | A4-applock follow-up | done |
| **MSGR-BLOCK-unblock-ui** | ✅ ЗАКРЫТ 2026-05-25 (`c89242e`). Settings → «Заблокированные контакты» → список ui.blocked + TextButton «Разблокировать» (Routes.BLOCKED, BlockedContactsScreen) | MSGR-BLOCK follow-up | done |
| **GROUP-leave-wire / GROUP-remove-wire** | ✅ ПОЛНОСТЬЮ ЗАКРЫТ 2026-05-26. S1 wire-codec (`84b9032`) + S2 dispatcher+FFI (`866c51b`: emit_lxmf_or_apply_receipt arms с forge-protection, NodeEvent::{RosterMemberLeft/RosterMemberRemoved/RosterRemovedSelf}, sendRosterLeave/sendRosterRemove FFI) + S3 Android (`69ceeae`: NodeViewModel reduce + RosterViewScreen pre-leave/pre-remove wire + RosterHash helper SHA-256[..16] + auto-pop self-removed). 7 unit + workspace 62/62 + compileDebugKotlin BUILD SUCCESSFUL. Carry [GROUP-remove-wire-fanout] — owner шлёт ТОЛЬКО исключённому member'у, не остальным. | G-S2 carry | done |
| **SEC-4-cleanup #2** | ✅ ЗАКРЫТ 2026-05-25 (`c988ef7`). FFI-input DEK Vec'и оборачиваются в Zeroizing на 3 entry points (recovery_wrap_dek, unlock_dek, backup_export) — heap-buffer не переживает scope | SEC-4 follow-up | done |
| **A-S1-persistence-shim** | ✅ ЗАКРЫТ 2026-05-25 (S1+S2+S3+S4). MLS-state выживает рестарт через `mls_state` table (Tier-2 sealed, CAS-versioned) + save-before-send invariant в RatchetRegistry + restore_established API. Carry [A-S1-persist-startup-wiring] **design-fixed 2026-05-28** (вариант (a) + 3 user-input: fingerprint marker / desync UX dialog / lower-dest-hash tie-breaker). Multi-slice трек частично реализован (см. ниже). | A-S1-persist | в работе |
| **A-S1-persist-startup-wiring** | S1 ✅ `05db486` `Session::state_fingerprint()` (SHA-256[:16] от epoch_authenticator, drift-detect). S2 ✅ `94d3fb5` `LinkRequest.restore_marker` Min-extension wire (24B epoch+fingerprint; vanilla-RNS отвергает 88/91 как BadPayloadLen). S3a ✅ `bcaf7d1` `Store::mls_state_list_credentials` + `min-node::link_initiator::build_restore_link_request` + `min-node::link_restore` (RestoreOutcome::Match\|DriftDetected\|NoMatch + 5 unit). S3b ✅ `2ffc152` `IncomingPacket::LinkRequest` pre-dispatch (silent-drop любой outcome; drift emit для UI; **v1 detection-only**, нет send-side). S4a-Rust ✅ `a679ef9` 2026-05-29 — FFI surface (`NodeEvent::SessionDesyncDetected` + `NodeApi::reset_ratchet` + `Store::mls_state_delete` + `NodeCommand::ResetRatchet`). **Carry:** S3c send-side initiator + timeout-fallback + tie-breaker + Match-fast-path resume (требует `ratchet_session` rework); S4b Android desync dialog + reset wiring; S5 2-node loopback-TCP integ. **Honest scope-cut**: drift event пока не эмитится в production (S3c send-side carry); FFI surface готов к моменту когда S3c добавит initiator. | A-S1-persistence-shim carry | S3c + S4b + S5 = multi-slice |
| **MSGR-CONTACT-DELETE (#16)** | Hard-wipe per-peer-1:1 state (design-locked 2026-05-28). **S1-Store ✅** `d330f2c` 2026-05-29 — `Store::forget_contact(peer_hash)` атомарный (inbox + outbox + known_destinations + proof_index cascade); `ForgetContactStats`; 4 unit. **S2-node ✅** `cf4138a` 2026-05-29 — `PathTable::remove` + `RatchetRegistry::remove` + `NodeCommand::ForgetContact` + dispatcher arm; partial-failure semantics (locked Store → in-memory cleanup всё равно); 3 unit. **S3-FFI ✅** `dab60bc` 2026-05-29 — `NodeApi::forget_contact(peer_hash_hex)` mirror reset_ratchet. **Carry S4-Android:** ChatListScreen long-press + confirm dialog + ContactStore wipe + on-device smoke. `mls_state` НЕ трогается (separate ResetRatchet action); `nonce_journal` НЕ трогается (global replay protection). | UX-D carry | Rust-track ✅; S4-Android = honest-boundary |
| **A-S4-group-wire-primitive** | `min:mls_welcome`/`min:mls_commit`/`min:mls_keypackage` wire-codec в min-lxmf (golden vs python-LXMF, SEC-5 strip). Orchestration НЕ делается — 4 decisions блокируют design (см. MSGR-GROUP-FS) | A-S4 carry | ~4-5 commits primitive-only |
| **A-S4c2-link-reuse / A-S4c2-multiple-secure-per-peer** | Multi-device + Link-reuse оптимизация (handshake-state-recovery) | A-S4c2 carry | средний slice |
| **A-S4c2-miss-resume** | EstablishSecureSession MISS → path-request → resume handshake | A-S4c2 carry | mirror R4b-MISS |
| **A-S2-LoRa-fallback** | Capability advertisement в identity (anti-downgrade в discovery) | A-S2 carry | теоретический, важен при mixed-version |
| **R4b-integ-link-reuse / R4b-integ-restart** | Resource Link-reuse + mid-Resource рестарт-recovery | R4b carry | оптимизация |
| **SEC-9-dispatch-race** | ProcessLifecycleOwner ON_STOP fire-and-forget ms-окно (Drop всё равно zeroize'ит) | SEC-9 carry | низкий риск |
| **S3c (real LinkChannelOutlet)** | `CHANNEL_CONTEXT`-arm — session-channel TYPING (текущий = meta-LXMF ✅) + session-channel post-channel | advisor + 3-5 дней |

## Honest-boundary on-device smoke (нужны 2 физ-устройства)

| ID | Scope | Origin |
|---|---|---|
| **BLE S6b** | Физ-2-Android (scan/advertise/GATT/MTU/battery) — единственный hardware-bound carry Шага 6 | BLE-track |
| **A-S4d on-device smoke** | 2-устр. mesh secure-session (зеркало R4c) | A-S4d carry |
| **R4b-integ live-mesh** | Крупное вложение Resource-over-Link на двух физ-устройствах | R4b carry |
| **MSGR-NOTIFY live-receive** | Live-receive checks (нет mesh-peer на эмуляторе) | NOTIFY N1 carry |

## Out of roadmap навсегда

- KaonicInterface (Beechat hardware) — zero-Beechat policy
- MAVLink, ATAK/WinTAK/iTAK, CoT, frequency-hopping, tactical extensions — threat-model §Слой 4
- Surveillance, location broadcast без user control, telemetry, AI/ML training data collection — threat-model §Слой 4
- **MSGR-CALLS** (voice/video) — LoRa/BLE полоса не тянет; mesh-MVP wontfix
- **MSGR-LINKPREVIEW** — metadata-leak против privacy-first wontfix

## Transport-mode (см. threat-model §Слой 2)

- `off` (default) — пользователь не передаёт чужой трафик
- `auto` — релей-mode включается когда `на зарядке + Wi-Fi + батарея >50%` (паттерн Briar)
- `on` — пользователь явно решил всегда быть релеем

Opt-in. Защита от того, чтобы стать невольным узлом для трафика malicious peer в той же сети.
