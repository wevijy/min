# SPDX-License-Identifier: Apache-2.0
# One-time link (run sheet, session 2): remove a contact, add it back through
# a one-time link, the second use does not work.
# No hook for the whole scene: the link is never on screen — "One-time link"
# puts it on the clipboard only (ui/nfc/NfcExchangeViewModel.kt:383,
# ui/contacts/CardShowPane.kt:147), and the clipboard of A cannot be read from
# a script or pasted on B. Removing a contact on a personal phone stays a
# person's step.
# Partial run: --set link=<min://intro?…> (a person copies it from A) makes B
# open it with `am start -d` and add the contact; the second open is dumped for
# a person (what "does not work" shows is not named by the run sheet).
scene_run() {
  if ! has_cfg link; then
    skip_rows "нет крючка: ссылка только в буфере обмена (NfcExchangeViewModel.kt:383)" link-first link-second
    return
  fi
  local r=B; have B || r=A
  sh_ $r am start -a android.intent.action.VIEW -d "'$(cfg link)'" $PKG >/dev/null; sleep 3
  if ui $r tap @string/intro_link_confirm_add --timeout 15 >/dev/null && ui $r has @string/intro_link_confirmed --timeout 15 >/dev/null; then
    vrow link-first PASS "добавлен" "intro_link_confirmed" "dump of ${SER[$r]}"
  else
    vrow link-first FAIL "нет подтверждения" "intro_link_confirmed" "dump of ${SER[$r]}"
  fi
  sh_ $r am start -a android.intent.action.VIEW -d "'$(cfg link)'" $PKG >/dev/null; sleep 5
  ui $r dump > $(dir_of $r)/link-second.txt
  vrow link-second PERSON "$(dir_of $r)/link-second.txt" "второй раз не срабатывает" "dump"
}
