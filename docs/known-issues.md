# Min — Known Issues (field bugs)

> **Open/closed status — GitHub Issues, after the repository is published.** This
> file keeps the detailed symptoms and diagnostic context that one tracker line
> cannot hold. Closed a bug → close the issue, and leave an entry here with a pin,
> so that a year later it is still visible what was actually observed.

## First look on phones (2026-10-18)

Release APK, build `9b663875`, several phones. Phone models and Android versions
were not recorded with the report. Status lives in the named tasks; as of
2026-12-24 four of the five are closed in code and one is open. None of the
closures has been re-checked on a phone.

- **[FT-12]** (P2) The launcher icon is the old greenish one, not the dark-orange
  brand, while the app inside has the new design. **Hypothesis:** confirmed by
  reading — the adaptive icon still carries the old light palette. TASK-389,
  closed `e75c8ec8`.
- **[FT-13]** (P3) Copying the recovery phrase or the contact link gives no
  "copied" notice; unclear whether the phrase leaves the clipboard after a minute.
  **Hypothesis:** no toast in the code; the 60 s clear is an in-memory timer and
  does not survive process death. TASK-391, closed `b74fb85e`.
- **[FT-14]** (P2) Showing and scanning the QR card both work, a new contact
  appears at the bottom of the screen, but it is in neither the chat list nor
  contacts. **Hypothesis:** the card import stores keys only; a chat row is born
  from an announce or a message. TASK-392, closed `6341dae4`.
- **[FT-15]** (P3) Changing the colour: it changes on the Account screen, but on
  the Settings tab it stays the old one. **Hypothesis:** two candidates (avatar
  colour drawn only in Account; accent not applied to `minColors.accent`), which
  one was seen is unknown. TASK-394, closed `176ea4f4`.
- **[FT-16]** (P1) On Nearby the second phone was found neither over Wi-Fi nor
  over BLE, even after toggling them off and on. **Hypothesis:** the first
  self-announce leaves within 2 s of node start, before a neighbour is known, the
  next one only after ~4 min, and toggling restarts the node; on Android 10–11 BLE
  permissions are never requested. Not measured. **How to reproduce:** two phones,
  same Wi-Fi, open Nearby, wait 5 min; record models, API, and `min-report.txt`
  from both. TASK-395, closed `c31217fce`: measured on two phones, 2026-12-28, Wi-Fi in
  3.3–7.5 s and Bluetooth in 3.5–9.9 s from the start of Min.

## How to file a new one

One entry = one observation by the user, in their own words, without a diagnosis.
The diagnosis goes in a separate line below and is marked as a hypothesis until it
is measured. The reason for this form: across the project history, reports were
systematically right about the symptom and wrong about the cause, and an entry that
mixed the two was later read as fact.

```markdown
- **[FT-N]** (P1|P2|P3) What was observed: screen, action, what happened
  instead of the expected result. **Hypothesis:** where the cause may be (mark it
  as a hypothesis). **How to reproduce:** steps.
```

## History: FT-1 … FT-11 (manual run 2026-05-30, all closed)

The first run of the app by a live user. Numbering 1:1 with the original
list of observations; carried over from the previous list, now deleted.

**Level of verification:** code + smoke test on an emulator (`c92c8a3` — FT-7…FT-11).
A full check on two physical devices is part of v1 acceptance, so these closures
will still be re-checked in the field.

| # | P | Observation | Closed |
|---|---|-----------|--------|
| FT-1 | P1 | A message to a counterpart with whom the dialog was started via QR: the recipient has neither a notification nor a dialog | `023c6a4` — inbound routing for QR-initiated contacts |
| FT-2 | P2 | After scanning someone else's QR, one's own QR is no longer shown | `2c345dd` — identity-QR state and scanner orientation |
| FT-3 | P1 · SECURITY | After setting a PIN there is no prompt to save the backup phrase, and the phrase itself is reachable without a gate. **Real incident:** a stranger photographed the phrase from the open app | `40c05f8` + `ea79077` — phrase moved to the Backup screen behind the gate |
| FT-4 | P2 | The profile name and icon cannot be changed | `2c345dd` + `669a783` — `identity_rename` via FFI |
| FT-5 | P1 | On app restart the PIN setting is wiped | `de3f027` — PIN persistence |
| FT-6 | P2 | Biometrics cannot be selected, the option is missing | `de3f027` — biometrics option |
| FT-7 | P2 | A white strip is always shown at the top, covering the system status bar | `59574bc` + `0380297` — edge-to-edge, `safeDrawingPadding` at the root |
| FT-8 | P3 | The About screen does not work | `40c05f8` — U6 Settings IA |
| FT-9 | P3 | Screen security + App lock + Blocked contacts to be merged into one "Privacy" window | `40c05f8` |
| FT-10 | P3 | Recovery password + backup + backup phrase to be merged into a separate window | `40c05f8` + `ea79077` |
| FT-11 | P2 | "New group" from the regular flow and from "New channel" are two different screens | `576c8c9` — single creation flow |

Lessons of this run that outlived the bugs themselves:

- **FT-3 was not a UX defect but an incident.** Exposing the secret and the absence
  of an offer to save it are two different problems in one line; they were fixed
  separately too.
- **FT-7 turned out to be a regression**, not a new bug: `safeDrawingPadding` at the
  root had been considered done. Hence the rule — the inset is set once at the root
  of `MainActivity`; duplication in screens gives an empty strip
  (later confirmed on the IME, `a097a97`).
- **FT-1 and FT-2 were one QR flow** that diverged into two symptoms.
