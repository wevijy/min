#!/usr/bin/env zsh
# SPDX-License-Identifier: Apache-2.0
# The whole sheet of phone run 1 in one call (TASK-821): the scenes one after
# another, one report, and the list of what is left for a person.
#
# usage: scripts/stand/run.sh --serial A=<serial> --serial B=<serial> [--serial R=<serial>]
#          --set peer_A=<B's name as A shows it> --set peer_B=<A's name as B shows it>
#          [--set KEY=VALUE ...] [--apk PATH] [--only a,b] [--skip a,b] [--out DIR]
#        scripts/stand/run.sh list
#
# --set goes to every scene, so a scene's red arm works here too
# (`--only chat --set deaf=1 --set see_s=4`). --apk is installed over the app
# once, before the first scene. A and B hold each other as contacts; the
# scenes put back what they change. `block` ends with a new exchange.
#
# The scenes share two radios, so they run in turn. A step that needs what is
# not there (a phone's Bluetooth, a third device, the PC as a contact) is
# SKIP, never PASS. Report: <out>/report.md; exit 1 on any FAIL and when a
# scene gave no verdict.
set -u
zmodload zsh/datetime
cd "${0:A:h}/../.."
STAND=$PWD/scripts/stand

# name of the step | scene | its own settings
STEPS=(
  "chat|chat|"
  "everyday|everyday|"
  "series-to-B|series|from=A to=B name=@peer_A link=any n=10"
  "series-to-A|series|from=B to=A name=@peer_B link=any n=10"
  "854|854|"
  "395|395|n=2"
  "424|424|n=2"
  "862|862|"
  "478|478|"
  "series-ble|series|from=B to=A name=@peer_B link=BLE n=50 ble_only=1"
  "832|832|"
  "641|641|n=2"
  "855|855|"
  "858|858|"
  "449|449|"
  "856|856|"
  "clock|clock|"
  "block|block|"
  "restart|restart|"
  "relink|relink|n=3"
  "minimised|minimised|n=4"
  "onetime|onetime|"
  "reports|reports|"
)
# What no scene sees; the numbers are tasks.
PERSON=(
  "QR by camera: each way, 5 s or faster (524, 883)"
  "Voice by ear: record, play, seek, speed up"
  "Video on the Redmi: the picture moves, not only the sound (577)"
  "Bluetooth off and on from the shade, Min not restarted (473)"
  "Carry a phone out of reach and back (478)"
  "The sound of a notification with the screen off (831)"
  "It vibrates; not when the system has it off (658)"
  "Min's lock and the fingerprint reader (623)"
  "Backup through the system window, on the Redmi into Download/Min (904)"
  "Reboot a phone, do not open Min, write to it (895)"
  '"Delete all data", last and only on purpose (879)'
)

[[ ${1:-} == list ]] && { for s in $STEPS; do echo "${s%%|*}"; done; exit 0; }
typeset -A CFG
SERIALS=(); SETS=(); APK=""; ONLY=""; SKIP=""; OUT=""
while (( $# )); do
  case $1 in
    --serial) SERIALS+=(--serial "$2"); shift 2 ;;
    --set) SETS+=(--set "$2"); CFG[${2%%=*}]=${2#*=}; shift 2 ;;
    --apk) APK=$2; shift 2 ;;
    --only) ONLY=,$2,; shift 2 ;;
    --skip) SKIP=,$2,; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    *) echo "unknown argument: $1"; exit 2 ;;
  esac
done
(( ${#SERIALS} )) || { echo "needs --serial A=… and --serial B=…"; exit 2; }
for n in ${(s:,:)${ONLY}} ${(s:,:)${SKIP}}; do
  [[ -z $n || -n ${(M)STEPS:#$n\|*} ]] || { echo "no such step: $n"; exit 2; }
done
OUT=${OUT:-target/stand/$(date +%Y%m%d-%H%M%S)-run}
mkdir -p $OUT; OUT=${OUT:A}

t0=$EPOCHREALTIME
for step in $STEPS; do
  parts=("${(@s:|:)step}"); name=$parts[1] scene=$parts[2]
  [[ -n $ONLY && $ONLY != *,$name,* ]] && continue
  [[ -n $SKIP && $SKIP == *,$name,* ]] && continue
  own=()
  for kv in ${(s: :)parts[3]}; do
    v=${kv#*=}; [[ $v == @* ]] && v=${CFG[${v#@}]:-}
    own+=(--set "${kv%%=*}=$v")
  done
  apk=(); [[ -n $APK ]] && { apk=(--apk $APK); APK=""; }
  t=$EPOCHREALTIME
  # The caller's --set comes last and wins.
  $STAND/scene.sh $scene $SERIALS $own $SETS $apk --out $OUT/$name > $OUT/$name.log 2>&1
  rc=$?
  print -r -- "$name	$rc	$(printf '%.0f' $(( EPOCHREALTIME - t )))" >> $OUT/steps.tsv
  echo "$name: exit $rc, $(tail -n 5 $OUT/$name.log | command grep -m1 ' items: ' || echo 'no verdict')"
done
printf '%s\n' $PERSON > $OUT/person.txt
python3 $STAND/verdict.py report $OUT $(printf '%.0f' $(( EPOCHREALTIME - t0 )))
