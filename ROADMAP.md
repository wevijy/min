# Min — Roadmap

Русская версия: [ROADMAP.ru.md](ROADMAP.ru.md)

> **This file says where the project is going and why.** It is not a list of
> tasks: the main known problems are in GitHub Issues, what changed for a user is
> in `CHANGELOG.md`.

## Vision

A messenger that keeps working when the internet is cut off and does not make
people pay for it with their privacy. As convenient as Telegram, on top of a mesh
that needs no carrier, no company's server and no account. Encryption is always
on. Metadata is kept to a minimum, and where it cannot be hidden, that is said
openly.

## Where we are — 2026-12-30

**Getting ready for the first release, the beta `0.1.0`.** It is about
conversations between two people: text, photos, voice messages, files, reactions,
disappearing messages, blocking and backup, over Bluetooth, local Wi-Fi and
through a node on somebody's server.

Groups and channels are written in the core and hidden in the app: people in them
do not have addresses that change yet, so an observer could recognise them.

What is left before the release: publish the source, create the signing keys,
build and sign the app and the node.

What nobody should be misled about:

- there has been no external security audit;
- Min has been tried by its author on a few phones, not by many people;
- it has not been checked over mobile internet yet;
- with Min in the background and the screen off, a Bluetooth connection can drop
  and come back.

What an observer can see is listed in `SECURITY.md`.

## What comes next

### 0.1 — the beta

The source on GitHub, then the app and the node in GitHub Releases. The beta
collects no statistics. App stores may come later.

### 0.2 — confidence

What is left here needs people who use the app:

- fix what the beta's users find;
- measure on real phones what so far has been measured mostly in a simulator:
  how Bluetooth behaves, how much battery Min takes, how fast a network of many
  phones comes together;
- groups and channels with addresses that change, as conversations between two
  people already have.

### 0.3 — finding each other far away

Two people can already meet with nothing but their phones: a card is handed over
as a QR code, by touching phones, as a link or as a file. Writing to someone far
away still needs a node that somebody added by hand. The aim is to make that step
easier without a public list of nodes, which would be easy to block.

### 1.0 — not a beta any more

Everything the beta's users ran into is fixed or named in `docs/known-issues.md`.
An external review of the cryptography is not planned for now; if that changes, it
will be said here.

### Later

- One person on several devices.
- Getting an identity back with the help of friends.
- Voice calls: only through a node, never over Bluetooth or radio. Nothing is
  designed yet.

## Red lines

They move only by an explicit decision, and this file then says when and why.

- **Zero-Beechat.** There is a Reticulum implementation in Rust already, but its
  vendor's products are aimed in part at military use (the Kaonic tactical mesh
  radio). A messenger for civilians should not stand on it, so Min implements the
  protocol itself: no Beechat code, no dependency, no interface to their hardware.
  More in `docs/threat-model-and-defense-layers.md`.
- **Relaying is never silent.** A phone passes other people's messages on by
  default and cannot read them. The app says so at first launch and lets the owner
  limit it by battery and by mobile data. Until 2026-12-07 this line said that
  relaying has to be switched on by hand; it was changed because a mesh whose
  phones do not relay does not connect people.
- **No features for war, surveillance or AI training. No telemetry.**
- **Protection against a quantum computer is the baseline, not an option.** Keys
  are agreed by X25519 together with ML-KEM-1024, messages are signed by Ed25519
  together with ML-DSA-65: both halves have to be broken, not one. For the sake of
  this Min gave up compatibility with Reticulum networks on 2026-06-22. Proposals
  to go back to classical cryptography alone are declined. The places where only
  the classical half works today are listed in `SECURITY.md`.
- **A change of the wire format comes with test vectors.**

## Not planned

- **Video calls.** Bluetooth and radio cannot carry them.
- **Link previews.** They tell somebody else's server what a person reads and when.
- **Compression that makes things up.** A generative codec can fit a photo into a
  hundred bytes because the receiver draws faces, words and numbers that nobody
  sent. A decoder in Min may lose detail; it may not invent it.
