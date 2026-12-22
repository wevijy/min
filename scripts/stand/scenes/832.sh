# SPDX-License-Identifier: Apache-2.0
# TASK-832: stop Min on B (Redmi) while A (Pixel) connects to it over
# Bluetooth, start it again; A's journal names the refusal and the link comes
# back (run sheet, session 3).
# Min's Wi-Fi is off at both for the scene (Bluetooth only), restored after.
# The moment is the first `peer connected` line in A's journal after B starts;
# B is force-stopped at once, started again after down_s (5 s).
# Thresholds: connect_s (120, the wait for the first connection) and
# reconnect_s (120). The refusal line (`min_service=` …, TASK-832 AC#1) is
# counted for a person: a stop in time need not produce one.
CONNECTED='min_node::node: peer connected'
tail_journal() { sh_ $1 run-as $PKG tail -n 200 files/logs/diag.log | command grep -E '^[0-9]+ ' }
wait_line() {  # role regex after-ms timeout -> seconds, empty on timeout
  local r=$1 rx=$2 after=$3 t=$4 t0=$(now) ms
  while (( EPOCHREALTIME - t0 < t )); do
    ms=$(tail_journal $r | command grep -E "$rx" | awk -v a=${after:-0} '$1>a{print $1}' | tail -n1)
    [[ -n $ms ]] && { secs_since $t0; return; }
    sleep 0.5
  done
}
scene_run() {
  local m1 m2 s1 s2 r
  if ! ble_ready A B; then skip_rows "нужен телефон (BLE, A и B)" 832-caught 832-refusal 832-reconnect; return; fi
  typeset -A was
  for r in A B; do was[$r]=$(wifi_state $r); set_wifi $r off >/dev/null; done
  min_stop B; sleep 2
  m1=$(journal_mark A); min_start B
  s1=$(wait_line A "$CONNECTED" "$m1" $(cfg connect_s 120))
  min_stop B
  judge 832-caught "$s1" le $(cfg connect_s 120) "A journal /$CONNECTED/ after B started; B stopped on it"
  sleep $(cfg down_s 5)
  m2=$(journal_mark A); min_start B
  s2=$(wait_line A "$CONNECTED" "$m2" $(cfg reconnect_s 120))
  judge 832-reconnect "$s2" le $(cfg reconnect_s 120) "A journal /$CONNECTED/ after B restarted"
  pull_journal A $(dir_of A)/832-journal.txt
  vrow 832-refusal PERSON "$(python3 - $(dir_of A)/832-journal.txt ${m1:-0} <<'PY'
import re, sys
n = sum(1 for l in open(sys.argv[1], encoding="utf-8", errors="replace")
        if re.match(r"^(\d+) ", l) and int(l.split()[0]) > int(sys.argv[2]) and "min_service=" in l)
print(n)
PY
)" "строка отказа при остановке" "A journal /min_service=/ (TASK-832 AC#1)"
  for r in A B; do [[ -n ${was[$r]} ]] && set_wifi $r ${was[$r]} >/dev/null; done
}
