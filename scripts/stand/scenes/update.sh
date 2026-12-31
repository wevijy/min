# SPDX-License-Identifier: Apache-2.0
# Install over the app (run sheet, session 1; migrations 80 and 81).
# Rows of Chats and Contacts before and after the install (the visible part of
# each list), equal; after it the journal has no crash and no TASK-303/697 line
# (rows left out of the history, crates/min-ffi/src/api_history.rs:228-239).
# An empty list before the install is an empty instrument: 0 = 0 proves nothing.
# Needs --apk. Arm: --set journal=files/logs/none.log fails the journal rows.
SCENE_OWNS_INSTALL=1
list_rows() {  # role tab-ref out-file
  open_tab $1 $2 >/dev/null; sleep 1; ui $1 rows > $3
}
compare_rows() {  # item before after
  local b=$(command grep -c . $2) a=$(command grep -c . $3)
  if (( b == 0 )); then vrow $1 FAIL "nothing read" "= before" "0 lines before the installation: $2"
  else judge $1 $a eq $b "lines after against $b before; $3"; fi
}
scene_run() {
  local r d mark
  if [[ -z $APK ]]; then skip_rows "needs --apk" chats contacts crash unreadable; return; fi
  for r in ${(ko)SER}; do
    d=$(dir_of $r)
    mark=$(journal_mark $r)
    list_rows $r @string/tab_chats $d/chats-before.txt
    list_rows $r @string/tab_nearby $d/contacts-before.txt
    install_apk $r || continue
    list_rows $r @string/tab_chats $d/chats-after.txt
    list_rows $r @string/tab_nearby $d/contacts-after.txt
    compare_rows chats-$r $d/chats-before.txt $d/chats-after.txt
    compare_rows contacts-$r $d/contacts-before.txt $d/contacts-after.txt
    pull_journal $r $d/after-journal.txt
    jcount crash-$r $d/after-journal.txt 'E crash: uncaught' eq 0 --after-ms "$mark"
    jcount unreadable-$r $d/after-journal.txt 'that do not decrypt were|a newer Min sealed were' eq 0 --after-ms "$mark"
  done
}
