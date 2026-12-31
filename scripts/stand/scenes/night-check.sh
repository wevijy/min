# SPDX-License-Identifier: Apache-2.0
# Night, morning half: --set night=<night-start's directory> --set pc_name=<chat of the sender>
# TASK-624 AC#3: every message the PC sent arrived (markers counted in the
#   chat's dump against sent.tsv), no `FGS time limit ran out`
#   (service/MinService.kt:1143) and no `previous exit` with a kill reason
#   (diag/DiagExits.kt:37) in the journal since the evening.
# TASK-66 (a): what arrived of the messages sent after the sixth hour — for a
#   person: the FGS limit stops the node (MinService.kt:1142-1146).
# System log: `ForegroundServiceDidNotStopInTime` counted on the phone, only
#   if the ring still reaches back to the evening; else "not visible".
# 579/614: the battery drop, unless the evening found the phone plugged in
#   (then Doze did not happen: §7 answer 5).
# An empty journal since the evening, or nothing sent, is an empty instrument.
KILLED='previous exit reason=(2|3|4|5|6|9|12|13|14) '
markers() {  # role id -> unique marker numbers seen in the open chat, scrolling back
  local r=$1 id=$2 seen="" before i w h
  read w h <<< "$(sh_ $r wm size | awk -F'[ x]' '/Physical/{print $3, $4}')"
  for i in {1..15}; do
    before=$seen
    seen=$(print -l -- ${=seen} $(ui $r dump | command grep -oE "night-$id-[0-9]+" | sed 's/.*-//') | sort -nu | tr '\n' ' ')
    [[ $seen == $before && $i -gt 2 ]] && break
    sh_ $r input swipe $((w/2)) $((h*3/10)) $((w/2)) $((h*7/10)) 300; sleep 1
  done
  print -r -- $seen
}
scene_run() {
  local N=$(cfg night "") d=$(dir_of A) id t0 ms sent got after6 late gotlate first cnt lvl0 lvl1
  if ! attached A; then skip_rows "needs a phone" 624-delivered 624-fgs-timeout 624-killed; return; fi
  if [[ -z $N || ! -d $N ]]; then vrow 624-delivered FAIL "nothing read" "--set night=<folder of the evening>" "-"; return; fi
  id=$(cat $N/night-id.txt); t0=$(cat $N/night-t0.txt)
  ms=$(cat $N/*/evening-ms.txt(N[1]) 2>/dev/null)
  pull_journal A $d/morning-journal.txt
  jcount 624-fgs-timeout $d/morning-journal.txt 'FGS time limit ran out' eq 0 --after-ms "$ms"
  jcount 624-killed $d/morning-journal.txt "$KILLED" eq 0 --after-ms "$ms"
  sent=$(command grep -c . $N/sent.tsv 2>/dev/null); sent=${sent:-0}
  got=""; local chat=0
  if has_cfg pc_name && open_tab A @string/tab_chats >/dev/null && ui A tap "$(cfg pc_name)" --timeout 5 --scroll 3 >/dev/null; then
    sleep 2; chat=1; got=$(markers A $id)
  fi
  print -r -- "$got" > $d/markers.txt
  if (( sent == 0 )); then vrow 624-delivered FAIL "nothing read" "= sent" "$N/sent.tsv is empty"
  elif ! has_cfg pc_name; then vrow 624-delivered FAIL "nothing read" "= $sent" "needs --set pc_name=…"
  elif (( ! chat )); then vrow 624-delivered FAIL "nothing read" "= $sent" "no chat '$(cfg pc_name)' on Chats"
  else judge 624-delivered ${#${=got}} eq $sent "markers night-$id-N in the chat dump vs $N/sent.tsv"; fi
  late=($(awk -F'\t' -v t=$((t0 + 6*3600)) '$2>t{print $1}' $N/sent.tsv 2>/dev/null))
  if (( ${#late} )); then
    gotlate=0; for i in $late; do [[ " $got " == *" $i "* ]] && (( gotlate++ )); done
    vrow 66-after-6h PERSON "$gotlate of ${#late}" "decides the kind of the service" "markers sent after t0+6h"
  else vrow 66-after-6h SKIP "nothing was sent after 6 h" - "$N/sent.tsv"; fi
  first=$(sh_ A "logcat -d -b system -v epoch | grep -m1 -E '^ *[0-9]+\.' | awk '{print int(\$1)}'")
  cnt=$(sh_ A "logcat -d -b system,crash | grep org.min.android | grep -c ForegroundServiceDidNotStopInTime")
  if [[ -z $first || $first -gt $t0 ]]; then vrow 624-system-log SKIP "the log ring went round: not seen" "= 0" "logcat -b system, first line at ${first:-?}"
  else judge 624-system-log ${cnt:-""} eq 0 "logcat -b system,crash filtered on the phone"; fi
  sh_ A dumpsys batterystats $PKG > $d/morning-batterystats.txt
  sh_ A "dumpsys battery | grep -E '^ *(level|AC powered|USB powered|Wireless powered):'" > $d/morning-battery.txt
  if command grep -q 'powered: true' $N/*/evening-battery.txt(N[1]); then
    vrow 579-614-battery SKIP "a night on the charger: no Doze" - "evening-battery.txt"
  else
    lvl0=$(awk '/level/{print $2}' $N/*/evening-battery.txt(N[1])); lvl1=$(awk '/level/{print $2}' $d/morning-battery.txt)
    measure 579-614-battery $([[ -n $lvl0 && -n $lvl1 ]] && echo $((lvl0 - lvl1))) le battery_drop_max "battery level points, evening − morning"
  fi
}
