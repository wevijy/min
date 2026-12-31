# SPDX-License-Identifier: Apache-2.0
# How long a neighbour is gone after Min died and came back, over Bluetooth
# alone (TASK-887). n (10) times: Min at A is stopped, 1 s, started; seconds
# from the start until A's journal has `peer connected addr=Ble`. The wait goes
# on for connect_s (60), so a slow meeting is a number and not a blank; the
# threshold is max_s (30). Then hold_s (6) with the link before the next stop.
# Arm that must go red: --set deaf=1 (Bluetooth in Min off at B).
scene_run() {
  local i m was items=()
  for i in {1..$(cfg n 10)}; do items+=(relink-$i); done
  if ! ble_ready A B; then skip_rows "needs A and B with Bluetooth" $items; return; fi
  was=$(wifi_state A); set_wifi A off >/dev/null
  [[ $(cfg deaf 0) == 1 ]] && set_ble B off
  for i in {1..$(cfg n 10)}; do
    min_stop A; sleep 1
    m=$(journal_mark A); min_start A
    wait_jline A 'min_node::node: peer connected addr=Ble' "$m" $(cfg connect_s 60)
    judge relink-$i "$JSECS" le $(cfg max_s 30) "A journal, Min started -> peer connected over Bluetooth"
    sleep $(cfg hold_s 6)
  done
  [[ $(cfg deaf 0) == 1 ]] && set_ble B on
  [[ -n $was ]] && set_wifi A $was >/dev/null
}
