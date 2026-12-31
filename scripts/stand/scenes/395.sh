# SPDX-License-Identifier: Apache-2.0
# TASK-395: seconds from starting Min to the peer showing as nearby, over
# Wi-Fi and over Bluetooth alone; N runs a mode (run sheet, session 2).
# --set peer_A=<B's name as A shows it>; n (default 5); near_timeout_s (180).
# Thresholds wifi_max_s, ble_max_s: given -> PASS/FAIL on the median, not
# given -> PERSON with the numbers. A run that timed out is a FAIL.
# Each run: force-stop Min on A, start it, open Contacts, poll the dump (each
# look is 1–2 s, so the time is an upper bound). Min's Wi-Fi: on at both for
# `wifi` (Bluetooth stays on: Min has no switch for it, K2), off at both for
# `ble`. TASK-570 (empty Chats) needs an empty profile: SKIP on personal phones.
median() { print -l -- "$@" | sort -n | awk '{a[NR]=$1} END{print (NR%2)?a[(NR+1)/2]:(a[NR/2]+a[NR/2+1])/2}' }
scene_run() {
  local N=$(cfg n 5) TO=$(cfg near_timeout_s 180) mode r i s t0 vals bad
  vrow 570 SKIP "нужен пустой профиль: на личных телефонах нельзя" - "personal phones hold chats"
  if ! attached A B; then skip_rows "нужен телефон (A и B)" 395-wifi 395-ble; return; fi
  if ! has_cfg peer_A; then skip_rows "нужен --set peer_A=…" 395-wifi 395-ble; return; fi
  typeset -A was
  for r in A B; do was[$r]=$(wifi_state $r); done
  for mode in wifi ble; do
    if [[ $mode == ble ]] && ! ble_ready A B; then skip_rows "нужен телефон (BLE)" 395-ble; continue; fi
    for r in A B; do set_wifi $r $([[ $mode == wifi ]] && echo on || echo off) >/dev/null; done
    vals=(); bad=0
    for i in {1..$N}; do
      min_stop A; sleep 2
      t0=$(now); min_start A; sleep 2
      s=$(near_secs A "$(cfg peer_A)" $([[ $mode == ble ]] && echo ble || echo any) $TO $t0)
      [[ -z $s ]] && { bad=$i; break; }
      vals+=($s)
    done
    if (( bad )); then vrow 395-$mode FAIL "прибор пуст" "попытка $bad: нет строки за $TO с" "Contacts dump"
    else measure 395-$mode $(median $vals) le ${mode}_max_s "median of ${(j:,:)vals} s, N=$N, am start -> row nearby"; fi
  done
  for r in A B; do [[ -n ${was[$r]} ]] && set_wifi $r ${was[$r]} >/dev/null; done
}
