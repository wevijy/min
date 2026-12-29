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
# Except the ports in STAND_KEEP: each boots off its own writable copy of the AVD
# (target/stand/keep/<port>, the AVD itself is not touched), so its accounts
# outlive a kill. The scene `walk` needs one:
#   STAND_PORTS="5570 5572" STAND_KEEP=5572 scripts/stand/emu.sh all <apk> 2
# A second stand next to a running one also needs its own air: another
# XDG_RUNTIME_DIR (mode 700) and TMPDIR.
# They draw on the host's GPU. With STAND_GPU=swiftshader_indirect (no GPU) a busy
# host compiles shaders for over 5 s and Android reports Min and System UI as
# not responding: `am_anr` in `logcat -b events` tells such a run.
set -u
cd "${0:A:h}/../.."
SDK=${STAND_SDK:-$HOME/Android/Sdk}
AVD_HOME=${STAND_AVD_HOME:-$HOME/.config/.android/avd}
AVD=${STAND_AVD:-min_test}
A=$SDK/platform-tools/adb
PKG=org.min.android
LOGS=target/stand/emu; mkdir -p $LOGS
PORTS=(${=STAND_PORTS:-5560 5562 5564})
KEEP=(${=STAND_KEEP:-})
typeset -A NAME; NAME=(5560 StandA 5562 StandB 5564 StandR 5566 StandT 5570 WalkA 5572 WalkB)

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

# A writable copy of the AVD for one port -> its AVD home. Copy-on-write where the
# file system can (btrfs); made once, later boots go on from it.
keep_home() {  # port
  local h=$PWD/target/stand/keep/$1
  if [[ ! -f $h/$AVD.ini ]]; then
    # Only what a boot needs: the rest is a running emulator's and may vanish mid-copy.
    mkdir -p $h/$AVD.avd && cp -a --reflink=auto $AVD_HOME/$AVD.avd/{config.ini,*.img,*.qcow2} $h/$AVD.avd/ || return 1
    print -l avd.ini.encoding=UTF-8 path=$h/$AVD.avd target=android-35 > $h/$AVD.ini
  fi
  print -r -- $h
}

# Each emulator its own Bluetooth IRK (TASK-867): off one AVD they all have the same
# one, so a third sees the other two under one device address, and their GATT answers
# mix. Fixed per port, so a KEEP disk copy already has it on the next boot.
own_irk() {  # port
  local irk=$(print -rn "min-stand-irk-$1" | md5sum) i f=/data/misc/bluedroid/bt_config.conf
  irk=${irk%% *}
  local has="grep -c '^LE_LOCAL_KEY_IRK = $irk' $f"
  for i in {1..30}; do
    [[ $($A -s emulator-$1 shell su 0 "grep -c '^LE_LOCAL_KEY_IRK' $f" 2>/dev/null | tr -d '\r') == 1 ]] && break
    sleep 1
  done
  [[ $($A -s emulator-$1 shell su 0 "$has" | tr -d '\r') == 1 ]] && return 0
  $A -s emulator-$1 shell "su 0 sh -c 'svc bluetooth disable; sleep 3; \
    sed -i \"s/^LE_LOCAL_KEY_IRK = .*/LE_LOCAL_KEY_IRK = $irk/\" $f; svc bluetooth enable'"
  for i in {1..20}; do
    sleep 1
    [[ $($A -s emulator-$1 shell settings get global bluetooth_on | tr -d '\r') == 1 ]] || continue
    # The stack rewrites the file as it comes up; what counts is what it kept.
    (( i >= 5 )) && [[ $($A -s emulator-$1 shell su 0 "$has" | tr -d '\r') == 1 ]] && return 0
  done
  echo "emulator-$1: no Bluetooth IRK of its own"; return 1
}

up() {
  local p i home; local -a ro
  for p in $KEEP; do keep_home $p >/dev/null || { echo "no disk copy for $p"; return 1; }; done
  for p in ${PORTS[1,${1:-2}]}; do
    [[ $($A -s emulator-$p get-state 2>/dev/null) == device ]] && continue
    home=$AVD_HOME ro=(-read-only)
    (( ${KEEP[(Ie)$p]} )) && { home=$(keep_home $p) || return 1; ro=(); }
    ANDROID_SDK_ROOT=$SDK ANDROID_HOME=$SDK ANDROID_AVD_HOME=$home setsid nohup \
      $SDK/emulator/emulator -avd $AVD -port $p -no-window -no-audio -no-boot-anim \
      -gpu ${STAND_GPU:-host} -no-snapshot $ro > $LOGS/boot-$p.log 2>&1 &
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
  each own_irk
}
install_one() {
  $A -s emulator-$1 uninstall $PKG
  $A -s emulator-$1 install -t -g $2 | command grep -q Success || return 1
  # Exempt already: the battery question comes with the first contact and would cover a scene.
  $A -s emulator-$1 shell dumpsys deviceidle whitelist +$PKG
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

# The pause after the name: the row on Contacts has a "Message" button, the
# same word as the chat's empty field, and the finger is faster than the chat opens.
hello() {
  local -a ps=($(up_ports)); local i j a b n rc=0
  for (( i = 1; i < ${#ps}; i++ )); do for (( j = i + 1; j <= ${#ps}; j++ )); do
    a=$ps[$i] b=$ps[$j]
    $A -s emulator-$a shell am start -n $PKG/.MainActivity >> $LOGS/hello.log 2>&1
    for n in 1 2 3; do ui $a has @string/tab_settings >> $LOGS/hello.log && break; $A -s emulator-$a shell input keyevent 4; sleep 1; done
    { ui $a tap @string/tab_nearby --timeout 5 && ui $a tap $NAME[$b] --timeout 8 && sleep 1 \
      && ui $a tap @string/chat_input --timeout 8 && ui $a type hello$b && sleep 1 \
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
