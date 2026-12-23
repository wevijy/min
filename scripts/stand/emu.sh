#!/usr/bin/env zsh
# SPDX-License-Identifier: Apache-2.0
# The emulator stand (TASK-821): 2-3 emulators that reach each other over
# Wi-Fi and over Bluetooth, ready for scripts/stand/scene.sh.
#
# usage: scripts/stand/emu.sh up [N]          boot N (2) emulators, ports 5560, 5562, 5564
#        scripts/stand/emu.sh install <apk>   Min from scratch on every one that is up
#        scripts/stand/emu.sh onboard         new accounts StandA, StandB, StandR
#        scripts/stand/emu.sh pair            every two exchange cards, both ways
#        scripts/stand/emu.sh near            after `pair`, before any message: everybody
#                                             sees everybody nearby, no request, no stranger
#        scripts/stand/emu.sh hello           every two write one message
#        scripts/stand/emu.sh all <apk> [N]   the six steps
#        scripts/stand/emu.sh down            stop these emulators only
#
# Bluetooth is netsim's virtual air: emulators of one netsimd scan, connect
# and exchange GATT like phones side by side. It has no distance, no loss and
# no vendor stack, so a PASS here does not replace the phone run.
# `hello` gives every pair a chat for the scenes that send into one; the mark
# "nearby" does not need it (TASK-860), and `near` checks that.
# The emulators run `-read-only` off one AVD: everything in them, the accounts
# included, is gone after `down`.
# They draw on the host's GPU. With STAND_GPU=swiftshader_indirect (no GPU) a busy
# host compiles shaders for over 5 s and Android reports Min and System UI as
# not responding: `am_anr` in `logcat -b events` tells such a run.
set -u
cd "${0:A:h}/../.."
SDK=${STAND_SDK:-/home/user/Android/Sdk}
AVD_HOME=${STAND_AVD_HOME:-/home/user/.config/.android/avd}
AVD=${STAND_AVD:-min_test}
A=$SDK/platform-tools/adb
PKG=org.min.android
LOGS=target/stand/emu; mkdir -p $LOGS
PORTS=(5560 5562 5564)
typeset -A NAME; NAME=(5560 StandA 5562 StandB 5564 StandR)

ui() { local p=$1; shift; timeout 60 python3 scripts/stand/ui.py emulator-$p "$@" }
up_ports() { local p; for p in $PORTS; do [[ $($A -s emulator-$p get-state 2>/dev/null) == device ]] && echo $p; done }
# Run <function> for every emulator at once; fail if any failed.
each() { local f=$1 p rc=0; shift; local -a pids
  for p in $(up_ports); do $f $p "$@" > $LOGS/$f-$p.log 2>&1 & pids+=($!); done
  (( ${#pids} )) || { echo "$f: no emulator is up"; return 1; }
  for p in $pids; do wait $p || rc=1; done
  (( rc )) && { echo "$f FAILED, logs:"; tail -n 4 $LOGS/$f-*.log; } || echo "$f ok (${#pids})"
  return $rc
}

up() {
  local p i
  for p in ${PORTS[1,${1:-2}]}; do
    [[ $($A -s emulator-$p get-state 2>/dev/null) == device ]] && continue
    ANDROID_SDK_ROOT=$SDK ANDROID_HOME=$SDK ANDROID_AVD_HOME=$AVD_HOME setsid nohup \
      $SDK/emulator/emulator -avd $AVD -port $p -no-window -no-audio -no-boot-anim \
      -gpu ${STAND_GPU:-host} -no-snapshot -read-only > $LOGS/boot-$p.log 2>&1 &
  done
  for p in ${PORTS[1,${1:-2}]}; do
    for i in {1..120}; do
      [[ $($A -s emulator-$p shell getprop sys.boot_completed 2>/dev/null | tr -d '\r') == 1 ]] && break
      command grep -q FATAL $LOGS/boot-$p.log 2>/dev/null && { command grep FATAL $LOGS/boot-$p.log; return 1; }
      sleep 1
    done
    (( i < 120 )) || { echo "emulator-$p did not boot"; return 1; }
    echo "emulator-$p up"
  done
}
install_one() {
  $A -s emulator-$1 uninstall $PKG
  $A -s emulator-$1 install -t -g $2 | command grep -q Success
}
onboard_one() {
  local p=$1
  $A -s emulator-$p shell am start -n $PKG/.MainActivity
  ui $p tap @string/onb_name_label --timeout 20 || return 1
  $A -s emulator-$p shell input text $NAME[$p]; $A -s emulator-$p shell input keyevent 111; sleep 1
  ui $p tap @string/onb_start --timeout 5 || return 1
  ui $p has @string/onb_connect_title --timeout 20 && ui $p tap @string/onb_connect_next --timeout 5 || return 1
  ui $p tap @string/onb_backup_saved --timeout 10 || return 1
  ui $p tap @string/onb_check_later --timeout 10 || return 1
  ui $p tap @string/battery_sheet_later --timeout 15
  ui $p has @string/tab_nearby --timeout 10
}
# The one-time link goes to the clipboard only; pasted into the Scan tab of
# the same phone it can be read off the screen.
card_link() {  # port -> min://intro?…
  local p=$1
  ui $p tap @string/tab_nearby --timeout 5 >&2; ui $p tapdesc @string/nearby_add_contact --timeout 5 >&2 \
    || ui $p tap @string/nearby_add_contact --timeout 5 >&2
  ui $p tap @string/card_link --timeout 8 >&2; sleep 1
  ui $p tap @string/card_tab_scan --timeout 5 >&2
  ui $p tap @string/card_link_paste --timeout 8 >&2; sleep 1
  ui $p dump | command grep -oE "min://intro\?[^']+" | head -n 1
  $A -s emulator-$p shell input keyevent 4 >&2
}
take_link() {  # port link
  $A -s emulator-$1 shell am start -a android.intent.action.VIEW -d "'$2'" $PKG
  ui $1 tap @string/intro_link_confirm_add --timeout 15 || return 1
  ui $1 has @string/intro_link_confirmed --timeout 15 || return 1
  $A -s emulator-$1 shell input keyevent 4
}
pair() {
  local -a ps=($(up_ports)); local g t l rc=0
  for g in $ps; do for t in $ps; do
    [[ $g == $t ]] && continue
    l=$(card_link $g 2>> $LOGS/pair.log)
    if (( ${#l} < 100 )); then echo "no card link from $NAME[$g]"; rc=1; continue; fi
    if take_link $t "$l" >> $LOGS/pair.log 2>&1; then echo "$NAME[$t] has $NAME[$g]"; else echo "$NAME[$t] did not take $NAME[$g]"; rc=1; fi
    sleep 1
  done; done
  return $rc
}

near_one() {  # port
  local p=$1 q rc=0
  $A -s emulator-$p shell am start -n $PKG/.MainActivity
  for q in 1 2 3; do ui $p has @string/tab_settings && break; $A -s emulator-$p shell input keyevent 4; sleep 1; done
  ui $p tap @string/tab_nearby --timeout 5 || return 1
  for q in $(up_ports); do
    [[ $q == $p ]] && continue
    ui $p rowhas $NAME[$q] '@string/nearby_presence_near|@string/nearby_presence_near_via' --timeout 45 \
      || { echo "$NAME[$q] is not nearby at $NAME[$p]"; rc=1; }
  done
  # The live control for the two absences: the rows above were found on this screen.
  ui $p has @string/nearby_strangers --timeout 1 && { echo "strangers at $NAME[$p]"; rc=1; }
  ui $p has @string/request_accept --timeout 1 && { echo "an open request at $NAME[$p]"; rc=1; }
  return $rc
}

hello() {
  local -a ps=($(up_ports)); local i j a b n rc=0
  for (( i = 1; i < ${#ps}; i++ )); do for (( j = i + 1; j <= ${#ps}; j++ )); do
    a=$ps[$i] b=$ps[$j]
    $A -s emulator-$a shell am start -n $PKG/.MainActivity >> $LOGS/hello.log 2>&1
    for n in 1 2 3; do ui $a has @string/tab_settings >> $LOGS/hello.log && break; $A -s emulator-$a shell input keyevent 4; sleep 1; done
    { ui $a tap @string/tab_nearby --timeout 5 && ui $a tap $NAME[$b] --timeout 8 \
      && ui $a tap @string/chat_input --timeout 8 && $A -s emulator-$a shell input text hello$b && sleep 1 \
      && ui $a tapdesc @string/chat_send_cd --timeout 5; } >> $LOGS/hello.log 2>&1 || { echo "$NAME[$a] could not write to $NAME[$b]"; rc=1; continue; }
    sleep 1; ui $a tap @string/sec_send_anyway >> $LOGS/hello.log
    if ui $a has '@string/nearby_presence_near|@string/nearby_presence_near_via' --timeout 60 >> $LOGS/hello.log; then echo "$NAME[$a] <-> $NAME[$b] nearby"
    else echo "$NAME[$b] not marked nearby at $NAME[$a] in 60 s"; rc=1; fi
    $A -s emulator-$a shell input keyevent 4; sleep 1; $A -s emulator-$a shell input keyevent 4
  done; done
  return $rc
}

case ${1:-} in
  up) up ${2:-2} ;;
  install) each install_one ${2:?apk} ;;
  onboard) each onboard_one ;;
  pair) pair ;;
  near) each near_one ;;
  hello) hello ;;
  all) up ${3:-2} && each install_one ${2:?apk} && each onboard_one && pair && each near_one && hello ;;
  down) for p in $(up_ports); do $A -s emulator-$p emu kill; done ;;
  *) sed -n '3,25p' $0; exit 2 ;;
esac
