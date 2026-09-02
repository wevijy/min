# Security Policy

## Reporting a vulnerability

**Do not open a public issue for a security problem.**

> ⚠️ **There is no reporting channel yet.** Min has not been released, and
> this repository has no remote (`git remote -v` → empty), so it cannot be
> reached from outside. An earlier version of this section pointed at “the
> address in the repository's commit history” — that history is anonymised and
> carries exactly one address, a placeholder nobody reads. Do not use it.
>
> Choosing a channel that exists is a precondition of publication, tracked
> internally as `SECURITY-MD-REPORT-CHANNEL-ABSENT`. Until it is chosen, this
> section promises nothing.

Once this repository is published, this section will name a channel that
actually exists, and GitHub's private vulnerability reporting (Security →
Report a vulnerability) will be enabled alongside it.

Please include: what you found, how to reproduce it, which commit you tested,
and what an attacker gains. A proof of concept helps more than a description.

Once a channel exists, the targets are an acknowledgement within **7 days** and
an assessment within **30 days**. Min is a small pre-release project maintained
in spare time; these are honest targets, not an SLA — and they start counting
only when there is somewhere to send a report.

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

- **Group traffic is distinguishable from one-to-one traffic, and this is
  accepted for v1.** A relay can tell the two apart without any key material
  and without measuring a single length: the frame class sits in bits 2-3 of
  the flags byte — byte `[0]` of every packet — where a conversation is
  `(Link, CONTEXT_RATCHET)` and group metadata is `(Single, CONTEXT_NONE)`.
  What a relay learns is only that a conversation is a group one; it does not
  learn the members, the group id, or any content. Padding cannot fix this (it
  can only lengthen a packet and does not touch byte `[0]`); the fix is to move
  group metadata onto Resource-over-Link, measured at roughly 14× the packet
  count for a six-member group, which is deferred until there is a way to
  measure what that buys. Tracked as `GROUP-META-SIZE-CLASS-VISIBLE`.
- **The live handshake is authenticated classically.** ML-DSA-65 is verified on
  static material (contact cards, PQ bundles) but is not on the automatic Link
  path. Post-quantum resistance for 1:1 comes from PQXDH → MLS and the offline
  envelope, not from the Link layer. Tracked as `PKT-F4`.
- **Metadata at rest is plaintext** in parts of the local database; this is an
  accepted trade-off recorded in the threat model.

The current list is tracked as GitHub issues, once this repository is
published.

## Supported versions

None yet. There has been no release; only `main` is maintained.

---

## По-русски

Отдельно: то, что групповой трафик отличим от личного, — **принятое
ограничение v1**, а не недосмотр. Признак лежит в байте `[0]` каждого пакета
(класс кадра), длина тут вторична. Релей узнаёт только «переписка групповая»;
ни участников, ни идентификатора группы, ни содержимого он не видит.

**Не открывайте публичный issue по проблеме безопасности.**

> ⚠️ **Канала сообщения об уязвимости пока нет.** Релиза не было, у
> репозитория нет remote'а (`git remote -v` → пусто), снаружи до него не
> дотянуться. Прежняя редакция отправляла «по адресу из истории
> коммитов» — история обезличена и несёт ровно один адрес-заглушку,
> который никто не читает. Пользоваться им не надо.
>
> Выбор существующего канала — предусловие публикации, отслеживается
> внутри как строка `SECURITY-MD-REPORT-CHANNEL-ABSENT`.

Когда канал появится, укажите, что нашли, как воспроизвести, на каком
коммите проверяли и что получает атакующий. Ответ — в течение 7 дней,
оценка — в течение 30; сроки считаются с момента, когда есть куда писать.

Min **не проходил аудит**, и часть слабостей уже известна и отслеживается —
см. список выше; полный список будет отслеживаться как GitHub issues после
публикации репозитория. Повторное сообщение о них
пользы не принесёт, а уточнение анализа — принесёт.
