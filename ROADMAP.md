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
| **5.x** | Видимые UX-слайсы: NEW-CHAT-1, CONN-STATUS-1, UX-B contact-persistence, **UX-C QR-scanner** | ✅ on-device verified |
| **SEC-2** | LXMF propagation stamp-PoW анти-спам (gate под `enforce_stamps`) | ✅ byte-exact vs python-LXMF |

## Шаги — остаток (порядок по зависимостям)

| Шаг | Scope | Статус | Оценка |
|---|---|---|---|
| **5.5** | **Usability closure**: UX-D richer relayed-status, contact delete/edit-UI, `min://`-URI-paste (R1) | 🔄 carry из 5.x | 2-4 дня |
| **5.6** | **Foreground service / фоновый приём** — приём сообщений при закрытом app + local-notification (R2; ранее утоплено в «7+») | ✅ MinService FGS + MSGR-NOTIFY N1 (`340f6ab`) | — |
| **6** | **BLEInterface** (Rust trait + Kotlin `BluetoothGatt`) — **dual-transport mesh** (BLE+AutoInterface одновременно, релей BLE↔Wi-Fi) + battery-дути-цикл. Под-пункты (R4): G11 MTU/MDU-discovery, G10 `MODE_*` revisit, G9 tunnel-table | ▶ ИСПОЛНЕНИЕ (план одобрен 2026-05-19 → `~/<каталог агента>/plans/spicy-tumbling-rain.md`; AUTO; advisor-gate перед слайсами) | 3-4 недели |
| **6.5** | **G8 `request()`/RESPONSE** (+ G7 `identify()`) — закрывает `PROP-WIRE-COMPAT`, interop с Sideband/Columba propagation-нодами (R5) | ⬜ | 1 неделя |
| **7a** | **Channel/Buffer (G6)** — надёжная двунаправленная доставка поверх Link (sequence/window/retry). Пререквизит приличного группового чата и typing-индикаторов (R3) | ⬜ | ~1 неделя |
| **7+** | **Группы** (GROUP dest), **Resource** (chunked transfer), **Ratchet** (announce-level FS, 30-дн ротация) — после 7a | ⬜ | — |
| **v0.3+** | rnsd-style standalone daemon, I2PInterface, UDPInterface, RNode/LoRa, Tauri 2 Desktop, iOS | ⬜ позднее | — |

> Feasibility-заметки по группам/каналам → `plans/groups-and-channels-feasibility.md`.

## Security / Infra (внеочередное, нужен design + premortem)

| ID | Scope | Приоритет |
|---|---|---|
| **R6 / SEC-1** | Key-at-rest: `<name>.identity` сейчас plaintext на диске. Дизайн: Keystore-wrapped-DEK vs Argon2id. memory `project_key_at_rest_deferred` | P1 — до публичного деплоя |
| **R7 / OPS-1** | Настоящий off-box remote (bus-factor); сейчас только локально + интерим-bundle. Push = ask-first | P1 |

## Out of roadmap навсегда

- KaonicInterface (Beechat hardware) — zero-Beechat policy
- MAVLink, ATAK/WinTAK/iTAK, CoT, frequency-hopping, tactical extensions — threat-model §Слой 4
- Surveillance, location broadcast без user control, telemetry, AI/ML training data collection — threat-model §Слой 4

## Transport-mode (см. threat-model §Слой 2)

- `off` (default) — пользователь не передаёт чужой трафик
- `auto` — релей-mode включается когда `на зарядке + Wi-Fi + батарея >50%` (паттерн Briar)
- `on` — пользователь явно решил всегда быть релеем

Opt-in. Защита от того, чтобы стать невольным узлом для трафика malicious peer в той же сети.
