# Min — Roadmap (стратегия, горизонт ~3 месяца)

Privacy-first mesh-мессенджер для устойчивости к интернет-шатдаунам.
Архитектура — `docs/mesh-messenger-architecture-final.md` +
`docs/threat-model-and-defense-layers.md`. Протокол — `docs/protocol-stack.md`.

> **Статус задач (open/closed) — НЕ здесь.** Источник истины =
> `CONTINUITY.md §Open backlog`. Полевые баги → `docs/known-issues.md`.
> История закрытий — git-лог. Этот файл = цели и темы квартала, не трекер.

## Видение

Полностью рабочий E2E-мессенджер уровня Telegram-UX, работающий поверх
mesh (Reticulum) без интернета. Шифрование всегда включено; метаданные
минимизированы; пользователь по умолчанию не релей чужого трафика.

## Где мы сейчас (2026-05-30)

Фундамент **готов и проверен end-to-end**: Reticulum-протокол (Шаги 1–7+:
identity/packet/transport/Link/AutoInterface/IFAC/propagation-node/
Channel-Buffer/Resource), forward-secrecy (MLS ratchet 1:1 + N>2),
key-at-rest (3 tier'а), BLE+Wi-Fi dual-transport, и Android-мессенджер с
полным набором фич (1:1/группы/каналы, ephemeral/reply/edit-del/read/react/
block, attach/file/voice/typing, app-lock, verify, notify, backup/export).
Зрелость кода высокая; **остаток — стабилизация в руках пользователя,
forward-secrecy для групп, и валидация на железе.**

## Темы квартала (по приоритету)

### 1. Стабилизация UX — «реально работает в руках» (P1, near-term)
Полевые баги из ручного прогона (`docs/known-issues.md`) блокируют доверие к
продукту. Критичные: доставка по QR-контакту (`FT-1`), персист PIN между
сессиями (`FT-5`), gate на backup-фразу — реальный инцидент утечки (`FT-3`,
SECURITY), регрессия edge-to-edge / белая полоса (`FT-7`). Затем профиль
(`FT-4`), QR-камера (`FT-2`), биометрия (`FT-6`), About (`FT-8`),
UX-группировка экранов (`FT-9`/`FT-10`/`FT-11`).

### 2. Forward-secrecy для групп + надёжность сессий (P1, bigger rock)
- MLS-resume после рестарта: `A-S1 S3c` send-side initiator + `S4b` Android
  desync-dialog + `S5` 2-node integ (требует `ratchet_session` rework).
- `A-S4-group-wire` — FS-upgrade групп поверх MLS (текущее = owner-relay).
  **Блокирован 4 decisions:** roster↔MLS mapping, KeyPackage publication,
  Welcome bootstrap, fan-out. Дизайн-фаза до кода.

### 3. Доработка фич мессенджера (P2–P3)
Реально открыты: `MSGR-SEARCH` (локальный поиск, dec-on-query), `MSGR-PROFILE`
(имя/аватар/статус — груминг wire-shape), `MSGR-FWD` (пересылка),
`MSGR-CHANNEL` polish, `MSGR-INCOGNITO` (privacy-framework, большой design),
`MSGR-MULTIDEV` (linked devices — sync-protocol, дизайн-фаза).

### 4. Hardening и инфраструктура (P1–P3)
- **`OPS-1` off-box remote** — bus-factor risk: репозиторий только локально +
  интерим-bundle. Настоящий remote (push = ask-first). Наивысший инфра-приоритет.
- `META-SPAM-MVP` — анонимный admission/rate-limit/forward-TTL (когда группы
  публичные; 4 decisions, дизайн → `plans/meta-spam-defense-design.md`).
- `SEC-12` crypto-agility (wire algo-tag), `SEC-15` TOFU UI, `SEC-1c v2`
  (`KEY_LAST_ADDR`/`KEY_PROP_NODE` sealing), `IDEXPORT #2` social-recovery —
  каждый = отдельный дизайн-вопрос.
- **`WIRE-CRYPTO-2` (план, decided 2026-05-31): переход с RNS-совместимого wire-
  формата на собственный, более стойкий, СОЗНАТЕЛЬНО разменивая совместимость
  с python-rns на устойчивость.** Триггер для `SEC-12` (algo-tag даёт
  negotiation, чтобы катить новый suite, а старый держать decrypt-only).
  Кандидаты: AEAD вместо AES-CBC+HMAC (ChaCha20-Poly1305/AES-GCM), PQ-гибрид
  на wire (X25519+ML-KEM — то, что red-line сейчас держит только at-rest).
  **Gate:** сначала эмпирически подтвердить, что работают личные чаты, MLS-
  группы и каналы E2E (2 устройства); только потом ломать wire-compat. ⚠️
  Прямо конфликтует с текущим red-line «Wire crypto = RNS 1.2.5 compat» —
  при старте этой темы red-line пересматривается явным решением автора
  (а не дрейфом). Zero-Beechat остаётся в силе.

### 5. Валидация на железе (нужны 2 физ-устройства, не autonomous)
`BLE S6b` (scan/advertise/GATT/MTU/battery), `A-S4d` secure-session smoke,
`R4b-integ` крупный Resource-over-Link, `MSGR-NOTIFY` live-receive,
`SEC-BLE` mutual-auth on-device.

### 6. UI-редизайн (design-track, отдельная ветка) (P2, parallel-track)
Выравнивание 4 экранов (Список чатов / Чат / Поблизости / Настройки) под мокапы
из внешний дизайн-инструмент: folder-tabs, статус-чип вместо баннера, liquid-glass нижний
бар, Telegram-точность бабблов/строк, per-message delivery-индикатор, новый
под-экран «Интерфейс». Токены палитры уже совпадают с `Color.kt` — дельта
структурная. Делается на ветке `ui-redesign` (от `ft-batch-integration`),
мердж после багфиксов. Handoff-spec + план по майлстоунам →
`docs/ui-redesign/README.md`. Статус → `CONTINUITY.md §Open backlog → UI-REDESIGN`.

## Red lines (вне roadmap навсегда)

- **Zero-Beechat:** ни одной зависимости от BeechatNetworkSystemsLtd
  (`reticulum`/`Reticulum-rs`/`kaonic-*`/`rns-*`). Reticulum как *протокол*
  (Public Domain) реализуем сами по python-rns референсу; PR в upstream не шлём.
- **Wire crypto** = AES-256-CBC + HMAC-SHA256 + X25519 + Ed25519 (RNS 1.2.5);
  AES-128 = decrypt-only fallback. PQ-примитивы только at-rest, никогда на wire.
- **Никаких** military/surveillance/tactical/AI-training расширений
  (Kaonic, MAVLink, ATAK/CoT, frequency-hopping, telemetry) — threat-model §Слой 4.
- **wontfix:** `MSGR-CALLS` (LoRa/BLE полоса не тянет), `MSGR-LINKPREVIEW`
  (metadata-leak).

## Transport-mode (threat-model §Слой 2, opt-in)

`off` (default — не релеишь чужой трафик) · `auto` (релей при зарядка+Wi-Fi+
батарея >50%, паттерн Briar) · `on` (всегда релей). Защита от роли невольного
узла для трафика malicious peer.

## Указатели

- Статус открытых задач → `CONTINUITY.md §Open backlog`
- Полевые баги (детальные симптомы) → `docs/known-issues.md`
- Протокол + wire-константы + осознанные девиации → `docs/protocol-stack.md`
- Gap vs Reticulum → `plans/reticulum-gap-analysis.md`
- Дизайн групп/каналов / анти-спам / long-investment → `plans/*.md`
- История (что и когда закрыто) → `git log`
