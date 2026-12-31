# SPDX-License-Identifier: Apache-2.0
# A series of messages through the screen of the sender (TASK-821, TASK-893):
# type, press Send, wait until the receiver's journal has it. Every message
# must arrive once, over the link that was asked for.
#   --set name=<the receiver as the sender sees it>   required
#   --set from=B --set to=A                           who writes to whom
#   --set n=50 --set every_s=0                        0: the next goes when this one is in;
#                                                     23: a sparse series, the link goes quiet between
#   --set link=BLE                                    the link the journal must name; `any`: not judged
#   --set msg_s=10 --set total_s=180                  thresholds: one message, the whole series
#   --set ble_only=1                                  Min's Wi-Fi is off on both for the series, on after
#                                                     it; without it the radio is the caller's
# Arm that must go red: --set deaf=1 (Min's Bluetooth is off at the receiver
# for the whole series, and on again after it).
scene_run() {
  local from=$(cfg from B) to=$(cfg to A) name=$(cfg name) n=$(cfg n 50) every=$(cfg every_s 0) link=$(cfg link BLE)
  local limit=$(cfg msg_s 10) i t0 t1 m got=0 lost=0 worst=0 s tag=$(( EPOCHSECONDS % 100000 ))
  [[ -n $name ]] && attached $from $to || { vrow series FAIL "no --set name or no phone" - "--set"; return }
  if has_cfg ble_only; then
    ble_ready $from $to || { skip_rows "needs Bluetooth on both" series-received series-link; return }
    m=$(journal_mark $from); set_wifi $from off; set_wifi $to off
    # The link itself is judged by series-link: this only lets it come up.
    wait_jline $from 'nearby links wifi=0 ble=[1-9]' "$m" 60 || sleep 5
  fi
  if has_cfg deaf; then set_ble $to off || { vrow series-deaf FAIL "Bluetooth did not turn off" - "journal stand: ble"; return }; fi
  to_root $to >/dev/null
  open_tab $from @string/tab_chats >/dev/null && ui $from tap "$name" --timeout 5 >/dev/null \
    && ui $from tap @string/chat_input --timeout 5 >/dev/null || { vrow series FAIL "the chat did not open" - "ui $from"; return }
  settle $from 1
  m=$(journal_mark $to); t0=$(now)
  for i in {1..$n}; do
    ui $from type "s$tag-$i" >/dev/null && ui $from tapdesc @string/chat_send_cd --timeout 5 >/dev/null \
      || { vrow series-send FAIL "not sent: $i" "$n" "ui $from"; break }
    t1=$(now)
    (( i == 1 )) && ui $from tap @string/sec_send_anyway >/dev/null
    while (( EPOCHREALTIME - t1 < limit )); do
      s=$(received $to $m); (( s >= i - lost )) && break; sleep 0.1
    done
    s=$(secs_since $t1)
    if (( $(received $to $m) >= i - lost )); then got=$((got + 1)); else lost=$((lost + 1)); fi
    (( s > worst )) && worst=$s
    printf '%02d %s s received=%d\n' $i $s $(received $to $m) >> $OUT/series.txt
    has_cfg deaf && (( i >= 3 )) && break
    (( every > 0 && i < n )) && sleep $every
  done
  s=$(secs_since $t0)
  # A copy that comes late, or twice, shows up in the count.
  sleep 3
  judge series-received "$(received $to $m)" eq $n "journal $to: app_recv received"
  [[ $link == any ]] || judge series-link "$(received $to $m "link=$link ")" eq $n "journal $to: link=$link"
  judge series-worst $worst le $limit "send → journal, PC clock"
  (( every == 0 )) && judge series-total $s le $(cfg total_s 180) "PC clock"
  to_root $from >/dev/null
  open_tab $to @string/tab_chats >/dev/null; ui $to has "s$tag-$n" --timeout 5 >/dev/null; judge series-shown $? eq 0 "Chats of $to: the last text"
  has_cfg deaf && set_ble $to on
  has_cfg ble_only && { set_wifi $from on; set_wifi $to on }
  return 0
}
# Lines "received" in <role>'s journal after <ms>, with <text> in them.
received() {
  sh_ $1 run-as $PKG tail -n 3000 files/logs/diag.log | awk -v a=$2 -v t="${3:-link=}" '$1>a && /app_recv: received/ && index($0,t)' | wc -l
}
