# SPDX-License-Identifier: Apache-2.0
# TASK-871: two contacts whose clocks differ still find each other and the
# chat says that the clocks differ, on two emulators (it sets B's clock).
#   clock-run-*   B's clock goes 5 h ahead while Min runs; then Min at A is
#                 killed and started, so nothing goes on a Link made before;
#   clock-down-*  Min at both is stopped, B's clock goes 3 days back, both
#                 start: the change is noticed at the start;
#   clock-true-*  B's clock is right again: the chat's note goes away.
# In each arm a text goes each way and is looked for on the other's screen,
# timed by the PC: the journals' stamps move with the clock set here.
# --set peer_A=<B's name at A>, peer_B=<A's name at B>; deliver_max_s (60);
# note_max_s (60). Arm that must go red: --set skew_only=1 (the clock is set
# back to right before the look, so the note must be missing).
# The journal of a phone whose clock was moved holds stamps from the future: a
# later scene, taking its mark there, would wait for lines past them for ever
# (the whole sheet, 2026-12-28: 10 false FAILs). Kept in the report, then gone.
drop_moved_journal() {  # role
  local before=$(journal_mark $1)
  pull_journal $1 $(dir_of $1)/clock-journal.txt
  min_stop $1; sh_ $1 run-as $PKG rm -f files/logs/diag.log files/logs/diag.1.log
  min_start $1; sleep 5
  judge clock-journal "$(journal_mark $1)" lt $before "journal $1: the last stamp is under the moved clock's"
}
note() { ui $1 has @string/chat_clock_off_note "${@:2}" >/dev/null }
texts() {  # arm
  local s txt=${1//-/}$(date +%s) t0 T=$(cfg deliver_max_s 60)
  local pair from to
  for pair in "A B" "B A"; do
    from=${pair% *} to=${pair#* }
    s=""; open_chat $to "$(cfg peer_$to)"
    if send_text $from "$(cfg peer_$from)" $txt$from; then
      t0=$(now); ui $to has $txt$from --timeout $T >/dev/null && s=$(secs_since $t0)
    fi
    judge $1-$from-to-$to "$s" le $T "chat of $to: the text sent at $from, s"
  done
}
near_and_note() {  # arm
  local s t0 N=$(cfg note_max_s 60)
  judge $1-near "$(near_secs A "$(cfg peer_A)" any $N)" le $N "A Contacts tab: B nearby, s"
  local r
  for r in A B; do
    s=""; open_chat $r "$(cfg peer_$r)"; t0=$(now)
    note $r --timeout $N && s=$(secs_since $t0)
    judge $1-note-$r "$s" le $N "chat at $r: the note that the clocks differ, s"
  done
}
scene_run() {
  local r items=(clock-run clock-down clock-true)
  for r in A B; do have $r && is_emu $r || { skip_rows "needs two emulators" $items; return; }; done
  has_cfg peer_A && has_cfg peer_B || { skip_rows "needs --set peer_A=… peer_B=…" $items; return; }
  for r in A B; do min_start $r; set_clock $r 0; done; sleep 5
  open_chat A "$(cfg peer_A)"
  note A --timeout 3 && { vrow clock-control FAIL "the note shows with the right clock" "no note" "chat at A"; return; }
  vrow clock-control PASS "no note" "the clock is right" "chat at A"

  set_clock B 18000 || { vrow clock-set FAIL "the clock of B was not set" "+5 h" "date at B"; return; }
  sleep 3; min_stop A; min_start A; sleep 3
  [[ $(cfg skew_only 0) == 1 ]] && { set_clock B 0; sleep 20; }
  near_and_note clock-run; texts clock-run

  for r in A B; do min_stop $r; done
  set_clock B -259200; for r in A B; do min_start $r; done; sleep 3
  near_and_note clock-down; texts clock-down

  set_clock B 0; sleep $(cfg settle_s 30)
  for r in A B; do
    open_chat $r "$(cfg peer_$r)"
    note $r --timeout 3; judge clock-true-note-$r "$(( $? == 0 ))" eq 0 "chat at $r: the note is gone"
  done
  texts clock-true
  drop_moved_journal B
}
