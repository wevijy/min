# SPDX-License-Identifier: Apache-2.0
# TASK-476 and 472: the PC as the BLE central next to a phone for minutes
# (10) minutes; the phone's journal counts `peer disconnected` (0) and a
# message goes each way (run sheet, session 3).
# The PC node: `min run --identity <pc_identity> --ble --ble-role central`
# runs for the scene; the PC -> phone message goes through `min send` from
# --set sender=<identity> to --set to=<phone address> over --set server=…
# (a TCP listener next to the BLE node — none by default, then that half is
# skipped); phone -> PC: typed in the chat --set pc_name=… and looked for in
# the node's log. Before the minutes start, a live control: `peer connected`
# in the phone's journal within connect_s (60).
CONNECTED='min_node::node: peer connected'
scene_run() {
  local d=$(dir_of A) m s pid txt
  if ! on_phones A; then skip_rows "needs a phone (BLE)" 476-connected 476-disconnects 476-pc-to-phone 476-phone-to-pc; return; fi
  if [[ ! -x $MIN_BIN ]]; then vrow 476-connected FAIL "no $MIN_BIN" "min is built" "-"; return; fi
  m=$(journal_mark A)
  RUST_LOG=info $MIN_BIN run --identity $(cfg pc_identity pc) --ble --ble-role central --seconds $(( $(cfg minutes 10) * 60 + 120 )) > $d/pc-node.log 2>&1 &
  pid=$!
  s=""; local t0=$(now)
  while (( EPOCHREALTIME - t0 < $(cfg connect_s 60) )); do
    pull_journal A $d/j.txt
    python3 $STAND/verdict.py jcount /dev/null x $d/j.txt "$CONNECTED" ge 1 --after-ms "$m" | command grep -q ': PASS' && { s=$(secs_since $t0); break; }
    sleep 2
  done
  judge 476-connected "$s" le $(cfg connect_s 60) "phone journal /$CONNECTED/ after the PC node started"
  if [[ -z $s ]]; then kill $pid 2>/dev/null; return; fi
  sleep $(( $(cfg minutes 10) * 60 ))
  pull_journal A $d/476-journal.txt
  jcount 476-disconnects $d/476-journal.txt 'peer disconnected' eq 0 --after-ms "$m"
  if has_cfg to && has_cfg server; then
    $MIN_BIN send --identity $(cfg sender pc-send) --server $(cfg server) --to $(cfg to) --text "stand-476-$(date +%s)" --timeout 60 > $d/pc-send.log 2>&1
    judge 476-pc-to-phone $? eq 0 "min send exit code (delivery proof within 60 s)"
  else skip_rows "needs --set to=… server=…" 476-pc-to-phone; fi
  if has_cfg pc_name; then
    txt="stand476$(date +%s)"
    if open_tab A @string/tab_chats >/dev/null && ui A tap "$(cfg pc_name)" --timeout 5 >/dev/null; then
      ui A tap @string/chat_input --timeout 5 >/dev/null && ui A type $txt >/dev/null && settle A 1
      ui A tapdesc @string/chat_send_cd --timeout 5 >/dev/null; sleep 1
      ui A tap @string/sec_send_anyway >/dev/null  # SEC-15: an unverified contact asks once
    fi
    sleep 20
    judge 476-phone-to-pc $(command grep -c "$txt" $d/pc-node.log) ge 1 "PC node log carries the text"
  else skip_rows "needs --set pc_name=…" 476-phone-to-pc; fi
  kill $pid 2>/dev/null
}
