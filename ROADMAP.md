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
| **MSGR-ATTACH / MSGR-FILE** | R4c image-picker + R4d file-picker (LXMF `FIELD_IMAGE 0x06` / `FIELD_FILE_ATTACHMENTS 0x05` byte-exact) | ✅ on-device verified |
| **MSGR-APPLOCK** | A1+A2+A3+A4 — PBKDF2 PIN + AppLockVault Keystore + LockGateScreen + BiometricPrompt + ProcessLifecycleOwner relock | ✅ on-device verified |
| **MSGR-SCRSEC / MSGR-VERIFY / MSGR-NOTIFY N2** | FLAG_SECURE + Safety-Number + system-lockscreen redaction | ✅ |
| **IDEXPORT** | base + #1 recovery-password + #3 OR-gate backup envelope (passphrase ИЛИ мнемоника) | ✅✅ (#2 social = отдельный design) |
| **Sec batches** | SEC-4/5/7/10/11/14 (zeroize, unverified-strip, debug-logs, per-source RL, AES-256 type-split, propagation-payload Tier-2) | ✅ workspace-gate каждый |

## Шаги — остаток (порядок по зависимостям)

| Шаг | Scope | Статус | Оценка |
|---|---|---|---|
| **5.5** | Usability closure: UX-D richer relayed-status, contact delete/edit-UI, `min://`-URI-paste (R1) | 🔄 carry из 5.x | 2-4 дня |
| **6.5** | G8 `request()`/RESPONSE (+ G7 `identify()`) — закрывает `PROP-WIRE-COMPAT`, interop с Sideband/Columba propagation-нодами (R5) | ⬜ | 1 неделя |
| **S3c** | Real `LinkChannelOutlet` + `CHANNEL_CONTEXT`-arm; **разблокирует** MSGR-TYPING + group-channel UX (требует advisor — multi-crate coupling min-node↔min-channel) | ⬜ gated | 3-5 дней |
| **MSGR P2** | READ ✅ / REACT ✅ / BLOCK ✅ — closed 2026-05-24/25. EDITDEL → Batch A (planned). PROFILE → Cluster C (груминг). SEARCH/VOICE → defer / post-Channel | 🔄 LXMF `fields[0xFD]` инфра ✅; meta-dispatcher разделяемый | EDITDEL: 5-7 коммитов |
| **MSGR-GROUP** | Групповые чаты с admin/invite/member-mgmt UI (крипто-ядро S-GRP1 ✅ + RATCHET-1 ✅) | ⬜ нужен `[A-S4-group-wire]` carry | 1-2 недели |
| **MSGR-MULTIDEV** | Linked devices — нужен `[A-S4c2-multiple-secure-per-peer]` carry + identity-handoff design | ⬜ дизайн-фаза | — |
| **v0.3+** | rnsd-style standalone daemon, I2PInterface, UDPInterface, RNode/LoRa, Tauri 2 Desktop, iOS | ⬜ позднее | — |

> Feasibility-заметки по группам/каналам → `plans/groups-and-channels-feasibility.md`.
> META-SPAM-MVP дизайн → `plans/meta-spam-defense-design.md` (ждёт Q1-Q4 decisions).
> Long-investment-design (A/B/C-tracks) → `plans/long-investment-design.md` (A-track ✅ закрыт; B/C — см. ниже).

## Согласованные batches (план execution 2026-05-25)

Раздел фиксирует план обсуждённый в groom-сессии 2026-05-25 после
закрытия MSGR-REACT (5-слайс + fresh-outbox-ts fix). Полные wire-shape /
store-schema / UX-decisions раскрываются per-slice как обычно.

### Batch B — Android-only refinements (next; ждёт user-целей перед стартом)
- **MSGR-NOTIFY N2** — deep-link тап нотификации → MainActivity intent-extra → nav в конкретный чат
- **MSGR-NOTIFY N3** — per-sender MessagingStyle + имя контакта (reuse ContactStore)
- **SEC-13 (notif-scope)** — filename redaction в notification body (паттерн как MSGR-NOTIFY-lock-redaction / MSGR-SCRSEC)
- **SEC-17** — 24-word passphrase backup UX (Argon2id-инфра ✅ из IDEXPORT #3; нужен Android-UX-слой; FFI reconnaissance в первом коммите)
- **MSGR-IDEXPORT share-file UX** — SAF/ACTION_SEND кнопка в IdentityScreen (carry из IMPROVEMENTS:2090)

Размер: ~5-8 коммитов одной волной. Без user-input (после установки целей в groom-сессии).

### Batch A — wire-extension EDIT + DELETE-pair (mirror REACT/READ 5-слой каскад)
- **EDIT**: LWW последняя версия. Only sender of original can edit (auth-check автоматический через `(source_hash, target_ts_f64)` match). Wire `fields[0xFD]={"min:edit_t": f64, "min:edit_text": str≤capped}`; store v10 `+edited_text TEXT, +edited_at_ms INTEGER` на inbox/outbox (Tier-2 sealed как `content`).
- **DELETE-for-me**: тривиальный hard-DELETE row (no wire). Доступно на ВСЕХ msgs (моих и peer'овых).
- **DELETE-for-everyone**: wire `fields[0xFD]={"min:delete_t": f64}` meta-msg; store v10 `+deleted_at_ms INTEGER` (tombstone); UI рендерит «Message was deleted» placeholder. Доступно только на МОИХ msgs (auth-check автоматический).
- **Forward** → defer до MSGR-CHANNEL (privacy-concern в 1:1 / 1-to-N: forward-snippet нарушает privacy expectation отправителя; в public-каналах OK by-design).
- **Group permissions** → defer до MSGR-GROUP UX-слой.
- **Time-window удаления** (Telegram 48h ограничение) → не делаем; carry если потом понадобится.

Размер: 5-7 коммитов 5-слой каскад S1-min-lxmf → S2-min-store-v10 → S3-min-node → S4-min-ffi → S5-Android. Mirror MSGR-REACT pattern; переиспользует весь dispatcher / meta-msg / SEC-5-strip / local-echo / target_ts-cursor каркас.

### Cluster C — отдельный груминг
**MSGR-PROFILE** — wire-shape avatar/status broadcast (расширение AnnounceReceived app_data vs новый ProfilePacket), broadcast frequency, persist. Не стартуем без груминг-сессии.

### Cluster E — большие отдельные сессии (после Channel S2/S3/S4)
- **Channel S2/S3/S4** (state-machine + Link-integration + Buffer+bz2) — разблокирует TYPING / CHANNEL UX
- **MSGR-GROUP** UI/UX/routing над MLS group-ratchet (A-S3 `75e3f9a` ✅). Крипто-ядро готово; **остаётся:** group-state mgmt (sealed-prefs либо новая table), member-mgmt + admin-permissions UI, LXMF fan-out routing, group-create dialog
- **VOICE notes** (opus-attachments over R4d-base ✅) — **не** calls (MSGR-CALLS wontfix per IMPROVEMENTS)
- **TYPING** — gated на Channel session-layer (либо carry-альтернатива throttled meta-LXMF, не приоритет)
- **MSGR-CHANNEL** — broadcast one-to-many, требует Channel session-layer

### Defer / large design
- **MSGR-MULTIDEV** — live sync N-устройств (≠ backup handoff — handoff уже работает через IDEXPORT #3). Нужен sync-protocol (Signal pairing / Matrix cross-signing). Отдельный design.
- **MSGR-INCOGNITO** — это privacy-framework (per-permission матрица: кто видит online/typing/read/forward/invite/...). Большой отдельный design-трек, не одна фича.
- **SEC-15 TOFU UI** — отдельный груминг
- **SEC-12 crypto-agility** — отдельная golden-cycle redesign (P3)
- **IDEXPORT #2 social 4-из-7** (Shamir) — отдельная design-фаза

### A-track ✅ полный
A-S3 (MLS group ratchet N>2 members) ✅ ЗАКРЫТ `75e3f9a` 2026-05-24. Goal трека достигнут. Carries `[A-S4c2-multiple-secure-per-peer]` и `[A-S4-group-wire]` остаются — относятся к MSGR-GROUP UX (Cluster E).

### Wontfix (подтверждено)
- **MSGR-CALLS** voice/video (LoRa/BLE полоса не тянет)
- **MSGR-LINKPREVIEW** (metadata-leak против privacy-first)

## Security / Infra — ОТКРЫТЫЕ (нужны decisions или design-фаза)

| ID | Scope | Что блокирует | Приоритет |
|---|---|---|---|
| **R7 / OPS-1** | Настоящий off-box remote (bus-factor); сейчас только локально + интерим-bundle. Push = ask-first | bus-factor risk | P1 |
| **SEC-12** | Crypto-agility — wire `algo-tag` (golden-cycle redesign); detail в `IMPROVEMENTS.md §5` | future cipher-rotation | P3 |
| **SEC-13** | Filename leak — UX trade-off (показывать имя файла в notif/UI?) | privacy posture | P3 |
| **SEC-15** | TOFU UI — дизайн-выбор «новый ключ» (banner / modal / chat-event) | UX-decision | P3 |
| **SEC-17** | 24-word backup arm-M' для OR-gate (IDEXPORT #3 расширение mnemonic-armом) | UX + crypto-trade | P2 |
| **SEC-1c v2** | `KEY_LAST_ADDR` / `KEY_PROP_NODE` sealing (имена ключей в `.xml` всё ещё видны; sealed только значения) | dev-decision (counter-argument записан) | P3 |
| **META-SPAM-MVP** | OPEN/анонимный admission, `enforce_stamps`/rate-limit/forward-TTL — 4 decisions Q1-Q4 | анонимные ingress | P1 (when groups public) |
| **IDEXPORT #2** | Social 4-из-7 (Shamir-secret-sharing recovery arm) — отдельная design-фаза | UX-decision (кто доверенные lebenspartner) | P2 |

## Technical carries (планируется автономно по мере)

| ID | Scope | Origin | Размер |
|---|---|---|---|
| **MSGR-REPLY-persist** | `reply_quote` в `min-store` schema (выживает рестарт) | R3 carry 2026-05-18 | ▶ ВЕДЁТСЯ |
| **MSGR-ATTACH-progress** | Resource progress-event → FFI → Bubble progress-bar | R4c carry | ⬜ запланирован |
| **MSGR-NOTIFY-lock-redaction** | Conditional notification-content при `vault.isEnabled()` | A4-applock follow-up | ⬜ |
| **A-S4c2-persist / A-S1-persistence-shim** | `MinStoreProvider: openmls::StorageProvider` — ratchet-state выживает рестарт (через min-store SQLite + Tier-2 sealing) | A-track carry | advisor-checkpoint |
| **A-S4c2-link-reuse / A-S4c2-multiple-secure-per-peer** | Multi-device + Link-reuse оптимизация (handshake-state-recovery) | A-S4c2 carry | средний slice |
| **A-S4c2-miss-resume** | EstablishSecureSession MISS → path-request → resume handshake | A-S4c2 carry | mirror R4b-MISS |
| **A-S4-group-wire** | N>2 distribution для Add/Remove commits (multi-recipient mesh) | A-S3/A-S4 carry | блокер MSGR-GROUP с FS |
| **A-S2-LoRa-fallback** | Capability advertisement в identity (anti-downgrade в discovery) | A-S2 carry | теоретический, важен при mixed-version |
| **R4b-integ-link-reuse / R4b-integ-restart** | Resource Link-reuse + mid-Resource рестарт-recovery | R4b carry | оптимизация |
| **SEC-9-dispatch-race** | ProcessLifecycleOwner ON_STOP fire-and-forget ms-окно (Drop всё равно zeroize'ит) | SEC-9 carry | низкий риск |
| **S3c (real LinkChannelOutlet)** | `CHANNEL_CONTEXT`-arm — разблокирует MSGR-TYPING + group-channel UX | Channel S3c gate | advisor + 3-5 дней |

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
