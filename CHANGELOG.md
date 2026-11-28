# Changelog

All notable changes to Min are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

**There has been no release yet** (`git tag` carries no version tag).
Everything below is unreleased work on `main`. The first tag will be `v0.1.0`,
cut when the v0.1 milestone in
`ROADMAP.md` is met — bench acceptance on two devices, not an empty backlog.

History from before publication is summarised here. From the first public
commit on, `git log` is authoritative; this file summarises what a user or a
packager would care about.

## [Unreleased]

### Added
- Avatars over the wire: a 16×16 PNG travels in the same packet as the rest of
  the profile, within a 208-byte cap derived from the single-packet budget.
- In-chat message search, chat pinning, and a Saved-messages chat.
- Privacy toggles: typing indicators off (reciprocal), no-forward policy
  (`min:nofwd`) carried alongside the screenshot policy.
- A user-facing transport-mode toggle: relaying other people's traffic is
  off by default.
- `README`, `CONTRIBUTING`, `SECURITY`, and a bilingual `ROADMAP`.
- Per-pair meeting addresses for contacts made through a contact card: the
  two sides look for each other on addresses derived from a shared secret
  that change hourly, not on the permanent address, and the secret is erased
  with the contact. The app and the command-line client do not announce
  their permanent address and name unasked and do not answer on that
  address; contacts added by a bare address and groups do not work until
  they move to per-pair addresses (see Known issues).
- The Nearby tab is now Contacts: a contact next to the phone gets a
  "nearby" mark from per-connection tags only contacts recognise, other Min
  devices nearby are shown as a count, and their announced names are no
  longer kept. Blocking a contact erases the pair's meeting secret.
- Mail between contacts made through a card waits on a storage node under
  a per-pair mailbox address that changes daily, and the app collects it
  under a throwaway identity: the node is not shown the recipient's address
  or keys. The app no longer collects mail filed under its permanent
  address. The node erases such an envelope only for its recipient, not for
  whoever downloaded it.
- Contact card links are one-shot; a second holder of a used link is told to
  ask for a new one. The owner can also make one public link that works for
  every holder until it is revoked.
- A copied contact link and copied message text leave the clipboard on a
  timer, as the recovery phrase does.
- A network node added or removed in Settings joins or leaves the running
  node; the other connections stay up.
- RustSec advisories are checked against `Cargo.lock` in the Rust gate.
- `.gitleaks.toml`, verified to distinguish a real secret from the project's
  golden-byte test vectors.

### Changed
- **License changed from proprietary to Apache-2.0.**
- The post-quantum hybrid (X25519 ∧ ML-KEM-1024, Ed25519 ∧ ML-DSA-65 under an
  XChaCha20-Poly1305 AEAD suite) is now stated as the cryptographic baseline
  rather than a migration in progress. The classic RNS suite is not on the
  wire: the decoder names it only to reject it.
- Backup passphrase policy tightened from an OR-gate to an AND-gate.
- Local profile photos are stored as bytes rather than a content URI, which
  also fixed the photo being lost on restart.

### Fixed
- Cold-start stall under packet loss: a ~19-second window in which every send
  was rejected as already in flight. Measured 0 stalls in 480 runs against
  16 in 720.
- BLE reassembly could splice fragments from two packets into a plausible
  third one; closed with an inter-fragment timeout.
- Announce packets could exceed the wire budget (566 B against 475).
- Held opportunistic messages had no engine to release them: 0 deliveries in
  45 seconds became 10 out of 10.
- Group messages from an unknown sender were dropped silently.
- AutoInterface could not start without an explicitly named device.
- With no transport enabled, a sent message was not persisted anywhere while
  the UI said it would be delivered later; it is now queued as
  `awaiting_transport` and survives a restart.

- A message waiting for a contact who was away left up to an hour after the
  contact came back behind a relay. A relay now remembers a search for ten
  minutes and retells it to a node that connects, and the sender keeps its
  search alive; in the simulator the message leaves a quarter of a second
  after the return.

### Known issues
- A direct neighbour learns the permanent address and the display name from
  the announce, so a sensor in radio range can recognise a person at every
  meeting. The fix is partly built (`ROADMAP.md`, update of 2026-11-16).
- Group traffic is distinguishable from one-to-one traffic by the frame class
  in byte `[0]`, not by length (`GROUP-META-SIZE-CLASS-VISIBLE`).
