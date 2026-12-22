# SPDX-License-Identifier: Apache-2.0
# TASK-641 14a (run sheet, session 3), a stand-in: Min's Bluetooth stops
# while A's central is still dialing B. After A's `BLE radio stopped` line
# its journal must show no further step of a central handshake
# (`BLE central: MTU …`, `… written`, `AUTH_RESPONSE`, `peer connected`):
# the defect is a GATT client that `stop()` did not close and that goes on
# with `requestMtu`. The system Bluetooth switch is the user's (plan §7,
# question 1: no), so the stop goes through Min (hook K2) — the same
# `BleRadioManager.stop()`; the verdict is marked as the stand-in.
# A try: Wi-Fi in Min off at both, Bluetooth off at both, then on at B and
# last at A — the side that starts its scan last is the one that dials; at the
# first `BLE central: dial` in A's journal after that, A's Bluetooth off at once.
# A try whose link came up before the stop missed the window: SKIP, not a
# verdict. --set n (5), watch_s (15), connect_s (120).
# Arm that must go red: --set after_rx='BLE radio stopped' (the stop line itself).
DIAL='BLE central: dial'
STOPPED='BLE radio stopped'
LATE='BLE central: (MTU|[A-Z_]+ written|AUTH_RESPONSE|peer connected)'
scene_run() {
  local i m stop_ms dial_ms f n late caught=0
  if ! ble_ready A B; then skip_rows "нужен телефон (BLE, A и B)" 641-14a; return; fi
  typeset -A was
  for r in A B; do was[$r]=$(wifi_state $r); set_wifi $r off >/dev/null; done
  for i in {1..$(cfg n 5)}; do
    set_ble A off; set_ble B off; sleep 3
    set_ble B on; sleep 3
    m=$(journal_mark A)
    set_ble A on
    if ! wait_jline A "$DIAL" "$m" $(cfg connect_s 120); then
      vrow 641-14a-$i FAIL "нет контроля: '$DIAL' у A" "набор номера перед остановкой" "A journal"
      continue
    fi
    dial_ms=$(jms $JLINE)
    set_ble A off
    if ! wait_jline A "$STOPPED" "$dial_ms" 15; then
      vrow 641-14a-$i FAIL "нет строки '$STOPPED' у A" "остановка радио" "A journal"
      continue
    fi
    stop_ms=$(jms $JLINE)
    sleep $(cfg watch_s 15)
    f=$(dir_of A)/641-$i.txt
    pull_journal A $f
    if awk -v a=$dial_ms -v b=$stop_ms '$1>a && $1<=b' $f | command grep -q 'BLE central: peer connected'; then
      vrow 641-14a-$i SKIP "связь поднялась до остановки" "окно рукопожатия не поймано" "A journal between dial and stop"
      continue
    fi
    caught=$((caught + 1))
    late=$(cfg after_rx "$LATE")
    n=$(awk -v b=$stop_ms '$1>=b' $f | command grep -cE -- "$late")
    judge 641-14a-$i $n eq 0 "замена (K2, не системный переключатель): A journal /$late/ after '$STOPPED', $(cfg watch_s 15) s"
  done
  vrow 641-14a PERSON "поймано окон: $caught из $(cfg n 5)" "≥ 1 для вердикта" "A journal"
  for r in A B; do [[ -n ${was[$r]} ]] && set_wifi $r ${was[$r]} >/dev/null; set_ble $r on; done
}
