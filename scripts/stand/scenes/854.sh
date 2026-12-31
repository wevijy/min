# SPDX-License-Identifier: Apache-2.0
# TASK-854: a contact nearby shows as nearby on the Contacts tab, over Wi-Fi
# and over Bluetooth alone (run sheet, session 2; plan §3).
# --set peer_A=<B's name as A shows it> --set peer_B=<A's name as B shows it>
# Arm 1: Min's Wi-Fi on at both; arm 2: Min's Wi-Fi off at both (Bluetooth
# only; Min has no Bluetooth switch yet, K2). Both switches go back as found.
# Threshold near_max_s (default 120 s, also the wait). Arm: --set near_max_s=0.
scene_run() {
  local T=$(cfg near_max_s 120) w r s
  if ! attached A B; then skip_rows "needs a phone (A and B)" 854-wifi-A 854-wifi-B 854-ble-A 854-ble-B; return; fi
  if ! has_cfg peer_A || ! has_cfg peer_B; then skip_rows "needs --set peer_A=… peer_B=…" 854-wifi-A 854-wifi-B 854-ble-A 854-ble-B; return; fi
  typeset -A was
  for r in A B; do was[$r]=$(wifi_state $r); set_wifi $r on >/dev/null; done
  for r in A B; do
    s=$(near_secs $r "$(cfg peer_$r)" any $T)
    judge 854-wifi-$r "$s" le $T "Contacts: row '$(cfg peer_$r)' nearby, s from opening the tab"
  done
  if ble_ready A B; then
    for r in A B; do set_wifi $r off >/dev/null; done
    for r in A B; do
      s=$(near_secs $r "$(cfg peer_$r)" ble $T)
      judge 854-ble-$r "$s" le $T "Contacts: row '$(cfg peer_$r)' nearby · Bluetooth, Min Wi-Fi off at both"
    done
  else
    skip_rows "needs a phone (BLE)" 854-ble-A 854-ble-B
  fi
  for r in A B; do [[ -n ${was[$r]} ]] && set_wifi $r ${was[$r]} >/dev/null; done
}
