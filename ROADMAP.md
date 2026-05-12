# Min — Roadmap

Privacy-first mesh-мессенджер для устойчивости к интернет-шатдаунам. Архитектура зафиксирована в `mesh-messenger-architecture-final.md` и `threat-model-and-defense-layers.md`.

## Zero-Beechat policy (сквозное)

Min не использует ни одной зависимости от BeechatNetworkSystemsLtd: `reticulum` (crate), `Reticulum-rs`, `kaonic-*`, `rns-vpn-rs`, `rns-tun-rs`. Beechat поставляет mesh-радио (Kaonic) для tactical/military применений; Min — гражданский мессенджер. Reticulum как **протокол** (Public Domain с 2016) реализуется нами самостоятельно по `python-rns` (markqvist) как референс. PR в upstream Reticulum-rs не отправляются.

## Шаги

| Шаг | Scope | Срок |
|---|---|---|
| **1a** | `min-identity` — Ed25519 + X25519 + identity/destination hashing | 1-2 дня |
| **1b** | `min-packet` — Announce wire-format + HDLC framing | 3-4 дня |
| **1c** | `min-transport` + `min-cli` — TCP-клиент, interop с python rnsd | 3-5 дней |
| **2** | Data/Proof packets + Token encryption + Path table + LXMF minimal + persistent identity | 2-3 недели |
| **3** | TCPServerInterface + AutoInterface + Link layer + Transport routing + transport-mode (off/auto/on) | 3-4 недели |
| **4** | UniFFI + Android skeleton + IFAC + Reticulum config | 2-3 недели |
| **5** | Compose UI 1-on-1 chat | 2-3 недели |
| **6** | BLEInterface (Rust trait + Kotlin BluetoothGatt wrapper) | 3-4 недели |
| **7+** | Группы, Resource, Ratchet, foreground service, polishing | — |
| **позднее (v0.3+)** | rnsd-style standalone daemon, I2PInterface, UDPInterface, RNode/LoRa, Tauri 2 Desktop, iOS | — |

## Out of roadmap навсегда

- KaonicInterface (Beechat hardware) — zero-Beechat policy
- MAVLink, ATAK/WinTAK/iTAK, CoT, frequency-hopping, tactical extensions — threat-model §Слой 4
- Surveillance, location broadcast без user control, telemetry, AI/ML training data collection — threat-model §Слой 4

## Transport-mode (см. threat-model §Слой 2)

- `off` (default) — пользователь не передаёт чужой трафик
- `auto` — релей-mode включается когда `на зарядке + Wi-Fi + батарея >50%` (паттерн Briar)
- `on` — пользователь явно решил всегда быть релеем

Opt-in. Защита от того, чтобы стать невольным узлом для трафика malicious peer в той же сети.
