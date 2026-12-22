# SPDX-License-Identifier: Apache-2.0
# TASK-478 (run sheet, session 2): B out of A's Bluetooth reach, A writes to
# B, B comes back: seconds until A's bubble says "Delivered". A stand-in for
# the distance (plan §3, "замена"): Min's Bluetooth off at B (hook K2), and
# Min's Wi-Fi off at both, so Bluetooth is the only way. The real walk away
# stays a person's, once, to check the stand-in against it.
# Live controls: B's return is a new `peer connected` over Bluetooth in A's
# journal (a first one before B goes, too); B's going is A's departure line
# `nearby left … link=BLE` (hook K4).
# --set peer_A=<B's name as A shows it>; away_s (60): how long B stays away
# after the message; connect_s (120); deliver_s (300, the wait); threshold
# deliver_max_s (PERSON without). Arm that must go red: --set deliver_max_s=0.
CONNECTED='min_node::node: peer connected addr=Ble'
scene_run() {
  local m t0 s txt T=$(cfg connect_s 120)
  local items=(478-reach 478-away 478-back 478-delivered 478-walk)
  if ! ble_ready A B; then skip_rows "нужен телефон (BLE, A и B)" $items; return; fi
  if ! has_cfg peer_A; then skip_rows "нужен --set peer_A=…" $items; return; fi
  typeset -A was
  for r in A B; do was[$r]=$(wifi_state $r); set_wifi $r off >/dev/null; done
  set_ble B off; sleep $(cfg settle_s 5)
  m=$(journal_mark A); set_ble B on
  wait_jline A "$CONNECTED" "$m" $T
  judge 478-reach "$JSECS" le $T "A journal '$CONNECTED' (Bluetooth only, before B goes)"
  m=$(journal_mark A); set_ble B off
  wait_jline A 'nearby left .* link=BLE ' "$m" 60
  judge 478-away "$JSECS" le 60 "A journal 'nearby left … link=BLE' after B's Bluetooth off"
  txt="stand478$(date +%s)"
  send_text A "$(cfg peer_A)" $txt || vrow 478-sent FAIL "не отправлено" "отправка из чата" "UI of ${SER[A]}"
  sleep $(cfg away_s 60)
  m=$(journal_mark A); t0=$(now); set_ble B on
  wait_jline A "$CONNECTED" "$m" $T
  judge 478-back "$JSECS" le $T "A journal '$CONNECTED' after B's Bluetooth on"
  s=""
  if ui A rowhas $txt '@string/msg_status_delivered|@string/msg_status_read' --timeout $(cfg deliver_s 300) >/dev/null; then
    s=$(secs_since $t0)
  fi
  measure 478-delivered "$s" le deliver_max_s "A chat: bubble '$txt' Delivered|Read, s from B's Bluetooth on"
  vrow 478-walk PERSON "-" "один настоящий уход из зоны — человек" "run sheet 478"
  for r in A B; do [[ -n ${was[$r]} ]] && set_wifi $r ${was[$r]} >/dev/null; done
  set_ble B on
}
