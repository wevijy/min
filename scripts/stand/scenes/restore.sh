# SPDX-License-Identifier: Apache-2.0
# The whole way of a backup (TASK-916), two emulators that hold each other as
# contacts. A sends B texts and a file, turns read receipts off and saves a
# backup with files; Min at A is removed and installed anew, B writes while it
# is gone; A restores from the first screen. Then:
#   refuse   a wrong password, wrong words and a cut file are refused in words;
#   back     name, contact, texts, file and the receipts setting are there;
#   away     what B wrote while Min was gone comes by itself;
#   both     texts go both ways, no cards exchanged again;
#   wipe     "Wipe and restore" with a cut copy leaves the account as it was,
#            with the whole copy it brings it back.
# Emulators only: Min is uninstalled at A.
# --set peer_A=<B's name as A shows it> --set peer_B=<A's name as B shows it>
# Arm that must go red: --set stale=1 (the copy is made before the texts).
DOWN=/sdcard/Download
PASSWORD=Stand-restore-916
# The picker lists what the media store knows.
scan() { sh_ $1 content call --uri content://media --method scan_volume --arg external_primary >/dev/null }
backup_screen() {  # role
  open_settings $1 @string/s_account_sub >/dev/null && ui $1 tap @string/s_backup --timeout 5 --scroll 3 >/dev/null && settle $1 1
}
words_of() {  # role -> the 24 words in one line
  open_settings $1 @string/s_account_sub >/dev/null; ui $1 tap @string/id_backup_phrase --timeout 5 --scroll 3 >/dev/null
  ui $1 tap @string/onb_phrase_show --timeout 5 >/dev/null; settle $1 1
  ui $1 dump | command grep -oE "t='[0-9]+\. [a-z]+'" | sed -E "s/.*\. ([a-z]+)'/\1/" | tr '\n' ' ' | sed 's/ $//'
  ui $1 tap @string/close --timeout 3 >/dev/null; to_root $1 >/dev/null
}
save_backup() {  # role
  sh_ $1 rm -f "$DOWN/min-backup*.mbk"
  backup_screen $1; ui $1 toggle @string/backup_with_files on >/dev/null
  ui $1 tap @string/backup_export --timeout 5 --scroll 2 >/dev/null; settle $1 1
  ui $1 tap @string/backup_warn_ack --timeout 5 >/dev/null; ui $1 tap @string/backup_continue --timeout 5 >/dev/null; settle $1 1
  ui $1 tap @string/recovery_pw_label --timeout 5 >/dev/null; ui $1 type $PASSWORD >/dev/null
  # The first copy sets the account password, a later one asks for it.
  if ui $1 tap @string/recovery_pw_confirm >/dev/null; then ui $1 type $PASSWORD >/dev/null; ui $1 tap @string/applock_save --timeout 5 >/dev/null
  else ui $1 tap @string/action_confirm --timeout 5 >/dev/null; fi
  ui $1 tap SAVE --timeout 15 >/dev/null; sleep 3; to_root $1 >/dev/null
  sh_ $1 stat -c %s $DOWN/min-backup.mbk
}
try_copy() {  # role file password words
  ui $1 tap $2 --timeout 10 >/dev/null; settle $1 1
  ui $1 tap @string/recovery_pw_label --timeout 8 >/dev/null; ui $1 type "$3" >/dev/null
  ui $1 tap @string/backup_mnem_label --timeout 5 >/dev/null; ui $1 type "$4" >/dev/null
  ui $1 tap @string/backup_open --timeout 5 >/dev/null
}
send_file() {  # role name file
  open_chat $1 "$2"; ui $1 tapdesc @string/chat_attach_cd --timeout 5 >/dev/null; ui $1 tap @string/attach_file --timeout 5 >/dev/null
  ui $1 tap $3 --timeout 10 >/dev/null; settle $1 1
  ui $1 tapdesc @string/chat_send_cd --timeout 4 >/dev/null; ui $1 tap @string/sec_send_anyway >/dev/null
}
wipe_with() {  # role file words
  backup_screen $1; ui $1 tap @string/backup_import --timeout 5 --scroll 3 >/dev/null; settle $1 1
  try_copy $1 $2 $PASSWORD "$3"
  ui $1 tap @string/backup_wipe --timeout 6 >/dev/null || return 1
  ui $1 tapsub "$(cfg token_hint 'to confirm')" --timeout 5 >/dev/null; ui $1 type $(cfg token WIPE) >/dev/null
  ui $1 tap @string/backup_wipe_confirm --timeout 5 >/dev/null
}
scene_run() {
  local a=$(cfg peer_A) b=$(cfg peer_B) x=q$(( EPOCHSECONDS % 100000 )) apk=$OUT/min.apk words wrong size m
  if ! attached A B || [[ -z $a || -z $b ]] || ! is_emu A; then
    skip_rows "needs two emulators and --set peer_A=… peer_B=…" refuse back away both wipe; return
  fi
  adbs A pull $(sh_ A pm path $PKG | sed -n '1s/^package://p') $apk >/dev/null; judge apk $? eq 0 "A: the installed APK is kept"
  words=$(words_of A); judge words "$(print -r -- $words | wc -w)" eq 24 "A: words of the phrase"
  has_cfg stale && size=$(save_backup A)
  gen_file $OUT/$x.bin 1; adbs A push $OUT/$x.bin $DOWN/$x.bin >/dev/null; scan A
  m=$(journal_mark B); send_text A "$a" ${x}one; wait_jline B 'app_recv: received' "$m" 30; judge before-to "$JSECS" le 30 "journal B: A's text (control)"
  m=$(journal_mark A); send_text B "$b" ${x}two; wait_jline A 'app_recv: received' "$m" 30; judge before-from "$JSECS" le 30 "journal A: B's text (control)"
  send_file A "$a" $x.bin; sleep 3
  open_settings A @string/s_privacy >/dev/null; ui A toggle @string/s_read_receipts off >/dev/null; to_root A >/dev/null
  has_cfg stale || size=$(save_backup A)
  judge saved "$size" ge 100000 "A: the size of min-backup.mbk"

  adbs A uninstall $PKG >/dev/null; send_text B "$b" ${x}gone
  sh_ A "head -c 100000 $DOWN/min-backup.mbk > $DOWN/$x-cut.mbk"
  adbs A install -t -g $apk >/dev/null; judge anew $? eq 0 "A: Min installed anew"; scan A; min_start A
  wrong="abandon ${words#* }"
  ui A tap @string/onb_restore --timeout 20 >/dev/null; ui A tap @string/onb_restore_pick --timeout 5 >/dev/null
  try_copy A $x-cut.mbk $PASSWORD "$words"; ui A has @string/backup_bad --timeout 8 >/dev/null; judge refuse-cut $? eq 0 "A: a cut file"
  ui A has @string/onb_restore_pick >/dev/null || { ui A tap @string/cancel --timeout 2 >/dev/null; }
  ui A tap @string/onb_restore_pick --timeout 5 >/dev/null
  try_copy A min-backup.mbk Wrong-password-1 "$words"; ui A has @string/backup_bad --timeout 8 >/dev/null; judge refuse-password $? eq 0 "A: a wrong password"
  ui A tap @string/recovery_pw_label >/dev/null; ui A type --replace $PASSWORD >/dev/null
  ui A tap @string/backup_mnem_label >/dev/null; ui A type --replace "$wrong" >/dev/null; ui A tap @string/backup_open >/dev/null
  sleep 2; ui A has @string/backup_bad --timeout 8 >/dev/null; judge refuse-words $? eq 0 "A: a wrong word"
  ui A tap @string/backup_mnem_label >/dev/null; ui A type --replace "$words" >/dev/null; ui A tap @string/backup_open >/dev/null
  ui A has @string/backup_confirm_title --timeout 8 >/dev/null; judge back-asks $? eq 0 "A: is this your account"
  ui A tap @string/backup_confirm_ok --timeout 5 >/dev/null
  ui A tap @string/onb_connect_next --timeout 30 >/dev/null; ui A tap @string/battery_sheet_later --timeout 8 >/dev/null

  open_chat A "$a"; judge back-contact $? eq 0 "A Chats: B is there"
  ui A has ${x}gone --timeout 30 >/dev/null; judge away $? eq 0 "A: B's text written while Min was gone"
  judge back-sent "$(ui A count ${x}one)" eq 1 "A: its own text"; judge back-received "$(ui A count ${x}two)" eq 1 "A: B's text"
  judge back-file "$(ui A count $x.bin)" eq 1 "A: the file's bubble"; judge back-file-body "$(ui A count @string/file_gone)" eq 0 "A: the file came with the copy"
  snap A restored
  open_settings A @string/s_privacy >/dev/null; ui A state @string/s_read_receipts | command grep -qx off; judge back-setting $? eq 0 "A Privacy: read receipts are off, as before"
  m=$(journal_mark A); send_text B "$b" ${x}in; wait_jline A 'app_recv: received' "$m" 15; judge both-from "$JSECS" le 15 "journal A: B's text after the restore"
  m=$(journal_mark B); send_text A "$a" ${x}out; wait_jline B 'app_recv: received' "$m" 15; judge both-to "$JSECS" le 15 "journal B: A's text after the restore"

  wipe_with A $x-cut.mbk "$words"; judge wipe-cut-stops "$(ui A count @string/backup_wipe_confirm)" eq 0 "A: a cut copy is refused before the wipe"
  to_root A >/dev/null; open_chat A "$a"; judge wipe-cut-kept "$(ui A count ${x}out)" eq 1 "A: the account is as it was"
  wipe_with A min-backup.mbk "$words"; judge wipe $? eq 0 "A: Wipe and restore, the whole copy"; ui A has @string/backup_restored --timeout 20 >/dev/null; judge wipe-says $? eq 0 "A: restored"
  to_root A >/dev/null; m=$(journal_mark B); send_text A "$a" ${x}last; wait_jline B 'app_recv: received' "$m" 15; judge wipe-to "$JSECS" le 15 "journal B: A's text after it"
  sh_ A rm -f $DOWN/$x.bin $DOWN/$x-cut.mbk $DOWN/min-backup.mbk; rm -f $apk $OUT/$x.bin
  to_root A >/dev/null; to_root B >/dev/null
}
