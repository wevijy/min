# Security Policy

## Reporting a vulnerability

**Do not open a public issue for a security problem.**

Once this repository is published, use GitHub's private vulnerability reporting
(Security → Report a vulnerability) — it creates a private thread visible only
to the maintainers. Until then, contact the maintainer directly through the
address in the repository's commit history.

Please include: what you found, how to reproduce it, which commit you tested,
and what an attacker gains. A proof of concept helps more than a description.

You will get an acknowledgement within **7 days** and an assessment within
**30 days**. Min is a small pre-release project maintained in spare time; these
are honest targets, not an SLA.

## Scope

In scope: the Rust crates under `crates/`, the Android app under `android/`,
the wire protocol, key handling, and anything that lets an attacker read,
forge, or correlate messages.

Out of scope: findings that require a rooted or already-compromised device,
denial of service against a node the attacker already relays for (mesh nodes
are inherently reachable), and the deliberate limitations documented in
`docs/threat-model-and-defense-layers.md`.

## Known limitations — please read before reporting

Min is **not audited**. Several weaknesses are already known, documented, and
tracked; reporting them again is not useful, but improving on the analysis is:

- **Group traffic is distinguishable from one-to-one traffic by packet size
  alone**, with no key material needed. Encryption does not fix this — the
  stream cipher preserves length and there is no padding. Tracked as
  `GROUP-META-SIZE-CLASS-VISIBLE`.
- **An add-member burst sorts its recipients**: a new member receives one
  packet, an existing member receives two, so a relay can infer who is who.
  Tracked as `GROUP-BURST-SORTS-RECIPIENTS`.
- **The live handshake is authenticated classically.** ML-DSA-65 is verified on
  static material (contact cards, PQ bundles) but is not on the automatic Link
  path. Post-quantum resistance for 1:1 comes from PQXDH → MLS and the offline
  envelope, not from the Link layer. Tracked as `PKT-F4`.
- **Metadata at rest is plaintext** in parts of the local database; this is an
  accepted trade-off recorded in the threat model.

The current list lives in `CONTINUITY.md` → §Open backlog.

## Supported versions

None yet. There has been no release; only `main` is maintained.

---

## По-русски

**Не открывайте публичный issue по проблеме безопасности.** После публикации
репозитория пользуйтесь приватным каналом GitHub (Security → Report a
vulnerability); до тех пор пишите сопровождающему напрямую.

Укажите, что нашли, как воспроизвести, на каком коммите проверяли и что
получает атакующий. Ответ — в течение 7 дней, оценка — в течение 30.

Min **не проходил аудит**, и часть слабостей уже известна и отслеживается —
см. список выше и `CONTINUITY.md §Open backlog`. Повторное сообщение о них
пользы не принесёт, а уточнение анализа — принесёт.
