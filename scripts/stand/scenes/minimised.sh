# SPDX-License-Identifier: Apache-2.0
# Messages to a minimised Min, over Bluetooth alone (TASK-887): Min at A goes
# home, B writes n (8) texts gap_s (3) apart, then one more after quiet_s (45)
# without traffic. A notifies of each within wait_s (5), and A's process is the
# one that was minimised. The line is `notification: missed=`: with the store locked in
# the background the texts wait in the spool, and `app_recv: received` comes
# only once Min is opened.
# The first text waits until B has noticed that A's Wi-Fi is gone (about 20 s):
# before that it may go to the dead link, and the retry is TASK-914's 20 s,
# not this scene's 5.
# --set peer_B=<A's name as B shows it>
# Arm that must go red: --set stop=1 (Min at A stopped, not minimised).
scene_run() {
  local i m was p items=() b=$(cfg peer_B) n=$(cfg n 8) w=$(cfg wait_s 5) x=m$(( EPOCHSECONDS % 100000 ))
  for i in {1..$n}; do items+=(min-$i); done; items+=(min-after-quiet min-same-process)
  if ! ble_ready A B || [[ -z $b ]]; then skip_rows "needs A and B with Bluetooth and --set peer_B=…" $items; return; fi
  was=$(wifi_state A); m=$(journal_mark B); set_wifi A off >/dev/null
  if [[ -z $(near_secs B "$b" ble $(cfg connect_s 60)) ]]; then
    for i in $items; do vrow $i FAIL "A is not nearby at B over Bluetooth" "control before the action" "B Contacts tab"; done
  else
    [[ $was == on ]] && wait_jline B 'nearby left .*link=WIFI' "$m" $(cfg leave_s 40)
    p=$(min_pid A)
    if [[ $(cfg stop 0) == 1 ]]; then min_stop A; else sh_ A input keyevent KEYCODE_HOME; fi
    sleep 5
    for i in {1..$((n + 1))}; do
      (( i > n )) && sleep $(cfg quiet_s 45)
      m=$(journal_mark A); send_text B "$b" $x-$i
      wait_jline A 'notification: missed=' "$m" $w
      judge $items[$i] "$JSECS" le $w "A journal, notification of B's text while Min at A is minimised"
      sleep $(cfg gap_s 3)
    done
    [[ -n $p && $(min_pid A) == $p ]] && i=0 || i=1
    judge min-same-process $i eq 0 "pidof at A before and after"
  fi
  min_start A; [[ -n $was ]] && set_wifi A $was >/dev/null
  to_root B >/dev/null
}
