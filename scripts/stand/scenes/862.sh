# SPDX-License-Identifier: Apache-2.0
# TASK-862, the other half: a Min that is minimised still runs, so it stays
# "nearby". B (Bluetooth only at A's side, so Wi-Fi cannot hold the mark) is
# sent home and its screen goes off; for hold_s (150: over three times
# ALIVE_QUIET_MS + ALIVE_CHECK_MS) A's journal must have no `nearby left`
# and A's Contacts tab must still list B nearby.
# Live controls: B's BLE link was seen connecting, and at the end Min is
# stopped at B, after which the same journal line must come within
# leave_max_s (60) — a line that cannot appear proves nothing.
# --set peer_A=<B's name as A shows it>.
# Arm that must go red: --set stop_first=1 (B stopped, not minimised).
scene_run() {
  local items=(862-held 862-still-listed 862-control-stop) m n
  if ! ble_ready A B || ! has_cfg peer_A; then skip_rows "needs A and B with Bluetooth and --set peer_A=…" $items; return; fi
  local was=$(wifi_state A)
  set_wifi A off >/dev/null; set_ble A off; sleep 3
  m=$(journal_mark A)
  set_ble A on; min_start B
  wait_jline A 'min_node::node: peer connected addr=Ble' "$m" $(cfg connect_s 120)
  if [[ -z $JSECS || -z $(near_secs A "$(cfg peer_A)" ble $(cfg connect_s 120)) ]]; then
    vrow 862-held FAIL "no control: B is not nearby at A over Bluetooth" "control before the action" "A journal, Contacts tab"
  else
    m=$(journal_mark A)
    if [[ $(cfg stop_first 0) == 1 ]]; then min_stop B; else
      sh_ B input keyevent KEYCODE_HOME; sh_ B input keyevent KEYCODE_SLEEP
    fi
    sleep $(cfg hold_s 150)
    pull_journal A $(dir_of A)/862-j.txt
    n=$(awk -v a=${m:-0} '$1>a && /nearby left/' $(dir_of A)/862-j.txt | command grep -c .)
    judge 862-held "$n" eq 0 "A journal /nearby left/ in $(cfg hold_s 150) s, B minimised, screen off"
    judge 862-still-listed "$(near_secs A "$(cfg peer_A)" ble 15)" le 15 "A Contacts tab after the hold"
    m=$(journal_mark A); min_stop B
    wait_jline A 'nearby left .* links=0' "$m" $(( $(cfg leave_max_s 60) + 60 ))
    judge 862-control-stop "$JSECS" le $(cfg leave_max_s 60) "A journal /nearby left .* links=0/ after B was stopped"
  fi
  sh_ B input keyevent KEYCODE_WAKEUP; min_start B
  [[ -n $was ]] && set_wifi A $was >/dev/null
}
