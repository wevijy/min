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
- Device and Android version (or: the system `min` runs on):
- Transports enabled (BLE / Wi-Fi / TCP):
- Was a node involved?

## Logs

From the app: Settings → About → Share diagnostics. It shows everything that
will leave the phone before you send it. From a node: what `min` printed, or
`min-node log` on a server. Redact addresses and message contents if they are
real.
