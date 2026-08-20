---
name: Bug report
about: Something behaves differently from what you expected
labels: bug
---

**Do not use this for security problems.** See `SECURITY.md`.

## What happened

What you did, on which screen, and what happened instead of what you expected.
Describe the observation, not the diagnosis — a guess at the cause is welcome
but please label it as a guess, in its own paragraph.

## How to reproduce

Steps. If it only happens sometimes, say how often out of how many attempts;
"intermittent" is much less useful than "3 times out of 20".

## Environment

- Commit or build:
- Device and Android version (or: host OS for `min-cli`):
- Transports enabled (BLE / Wi-Fi / TCP):
- Was a node involved?

## Logs

`adb logcat` around the moment, or the node's `tracing` output. Redact
addresses and message contents if they are real.
