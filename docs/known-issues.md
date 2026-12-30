# Min — known issues

> **The main open problems are in GitHub Issues**, and new ones go there too.
> What Min cannot protect you from is in `SECURITY.md`. This file keeps the
> bugs people met on real phones, with what they saw on the screen. Every bug
> below is closed.

## First look on phones (2026-10-18)

FT-16 was measured on two phones. FT-12 to FT-15 were closed in code and had no
separate check on phones.

| # | What was seen | Closed |
|---|---|---|
| FT-12 | The launcher icon was the old greenish one, not the dark orange of the app itself | 2026-10-18 |
| FT-13 | Copying the recovery phrase or the contact link gave no "copied" notice, and it was unclear whether the phrase left the clipboard after a minute | 2026-10-19 |
| FT-14 | After scanning a contact's QR code, the new contact was in neither the chat list nor the contacts | 2026-10-19 |
| FT-15 | A changed colour showed on the Account screen, while the Settings tab kept the old one | 2026-10-19 |
| FT-16 | The second phone was not found nearby, neither over Wi-Fi nor over Bluetooth, even after both were turned off and on. Now they find each other over Wi-Fi in 3.3–7.5 s and over Bluetooth in 3.5–9.9 s from the start of Min | 2026-12-28 |

## First run of the app (2026-05-30)

Closed in code. FT-7 to FT-11 were checked on an emulator, not on phones.

| # | What was seen | What was done |
|---|---|---|
| FT-1 | A message to someone added by a QR code brought them neither a notification nor a chat | Messages from such contacts open a chat |
| FT-2 | After scanning someone's QR code, your own was no longer shown | Your code stays, and the scanner keeps its orientation |
| FT-3 | After a PIN was set, Min did not offer to save the recovery phrase, and the phrase could be opened without the PIN | The phrase is on the Backup screen and asks for the PIN |
| FT-4 | The profile name and picture could not be changed | Both can be changed |
| FT-5 | The PIN was lost when Min restarted | The PIN is kept |
| FT-6 | There was no way to unlock with a fingerprint or a face | Added |
| FT-7 | A white strip covered the phone's status bar | Min draws up to the edges of the screen |
| FT-8 | The About screen did not work | Works |
| FT-9 | Screen protection, app lock and blocked contacts were three separate places in Settings | One Privacy screen |
| FT-10 | The account password, the backup and the phrase were separate too | One Backup screen |
| FT-11 | "New group" opened two different screens | One screen. Groups are hidden in the app for now |
