#!/usr/bin/env zsh
# SPDX-License-Identifier: Apache-2.0
# One stand scene, one call (TASK-821, plans/hardware-stand.md §2.1).
#
# usage: scripts/stand/scene.sh <scene> [--apk PATH] [--serial A=<serial>] [--serial B=<serial>]
#                               [--set KEY=VALUE ...] [--out DIR]
#        scripts/stand/scene.sh list
#
# Steps: frame (model, API, versionName, lastUpdateTime, GIT_SHA from About)
# -> install when --apk is given (over the app, never uninstalling) -> start
# Min and mark the time -> the scene's actions (scripts/stand/scenes/<scene>.sh)
# -> collect into target/stand/<date-time>-<scene>/<serial>/ -> verdict.tsv.
#
# verdict.tsv: `item  PASS|FAIL|SKIP|PERSON  value  threshold  source`; the
# first row is the frame, the last line the count (scripts/stand/verdict.py).
# Exit 1 on any FAIL, on a failed frame and when no check ran.
#
# --set overrides a scene's thresholds and instruments, so every scene has an
# arm that must go red: an unreachable threshold, or `--set journal=<path>`
# naming a journal that is not there (`FAIL: прибор пуст`).
#
# Personal phones (plan §1.1): only Min is touched — its screens while it is
# on top (ui.py checks that before every dump), its own logcat (`--pid`), its
# files through `run-as`, `dumpsys` with Min's package name, getprop for the
# frame, force-stop and start of Min. The log buffers are not cleared: logcat
# is read from the scene's start time instead of `logcat -c`. snap.sh reads
# device-wide counters (power, netstats, /proc/net), so on a phone the runner
# takes its own Min-only snapshot and snap.sh runs on emulators only.
set -u
zmodload zsh/datetime
# printf of a float must give a dot: a ru_RU locale prints "3,4", which the
# verdict cannot read as a number (an empty instrument by mistake).
export LC_NUMERIC=C
cd "${0:A:h}/../.."
ROOT=$PWD
STAND=$ROOT/scripts/stand
A=${ADB:-/home/user/Android/Sdk/platform-tools/adb}
PKG=org.min.android
MIN_BIN=${MIN_BIN:-$ROOT/target/debug/min}

SCENE=${1:-}
[[ -z $SCENE || $SCENE == list || ! -f $STAND/scenes/$SCENE.sh ]] && {
  echo "scenes:"; for f in $STAND/scenes/*.sh; do echo "  ${f:t:r}"; done
  [[ $SCENE == list ]] && exit 0 || exit 2
}
shift
typeset -A SER CFG
APK=""; OUT=""
while (( $# )); do
  case $1 in
    --apk) APK=$2; shift 2 ;;
    --serial) SER[${2%%=*}]=${2#*=}; shift 2 ;;
    --set) CFG[${2%%=*}]=${2#*=}; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    *) echo "unknown argument: $1"; exit 2 ;;
  esac
done
OUT=${OUT:-target/stand/$(date +%Y%m%d-%H%M%S)-$SCENE}
mkdir -p $OUT
OUT=${OUT:A}
V=$OUT/verdict.tsv
: > $V

# ---------- helpers ----------------------------------------------------------
cfg() { print -r -- "${CFG[$1]-$2}" }
has_cfg() { (( ${+CFG[$1]} )) }
adbs() { local r=$1; shift; $A -s ${SER[$r]} "$@" }
sh_() { local r=$1; shift; $A -s ${SER[$r]} shell "$@" | tr -d '\r' }
ui() { local r=$1; shift; python3 $STAND/ui.py ${SER[$r]} "$@" }
vrow() { python3 $STAND/verdict.py row $V "$@" }
judge() { python3 $STAND/verdict.py judge $V "$@" }
jcount() { python3 $STAND/verdict.py jcount $V "$@" }
is_emu() { [[ ${SER[$1]} == emulator-* ]] }
dir_of() { print -r -- $OUT/${SER[$1]//[:\/]/_} }
now() { print -r -- $EPOCHREALTIME }
secs_since() { printf '%.1f' $(( EPOCHREALTIME - $1 )) }
# A pause for the screen to redraw: <s> through adb; the finger inside Min looks
# until the screen stands still, so there it is only the start of the redraw.
typeset -A VIA
via() { [[ -n ${VIA[$1]:-} ]] || VIA[$1]=$(ui $1 via); REPLY=${VIA[$1]} }
settle() { via $1; if [[ $REPLY == app ]]; then sleep 0.15; else sleep $2; fi }
min_pid() { sh_ $1 pidof $PKG }
min_start() { sh_ $1 am start -n $PKG/.MainActivity >/dev/null }
min_stop() { sh_ $1 am force-stop $PKG }

# An emulator's clock to the PC's plus <off-s>; fails if it did not take.
set_clock() {  # role off-s
  is_emu $1 || return 1
  sh_ $1 settings put global auto_time 0
  sh_ $1 su 0 date @$(( EPOCHSECONDS + $2 )) >/dev/null
  local got=$(( $(sh_ $1 date +%s) - EPOCHSECONDS - $2 ))
  (( got >= -5 && got <= 5 ))
}

have() { (( ${+SER[$1]} )) }
# Every role a real phone (BLE, the personal profile); emulators are not.
on_phones() { local r; for r in "$@"; do have $r && ! is_emu $r || return 1; done }
# Every role has a Bluetooth air to share: phones, or emulators (netsim's
# virtual air, scripts/stand/emu.sh). Phones and emulators do not mix.
ble_ready() {
  local r emu=0
  for r in "$@"; do
    have $r || return 1
    is_emu $r || continue
    emu=$((emu + 1))
    sh_ $r dumpsys bluetooth_manager | command grep -qE '^ *enabled: true' || return 1
  done
  (( emu == 0 || emu == $# ))
}
# Every role attached (an emulator will do).
attached() { local r; for r in "$@"; do have $r || return 1; done }
skip_rows() { local why=$1 i; shift; for i in "$@"; do vrow $i SKIP "$why" - -; done }

# Min's own Wi-Fi switch (Settings -> Network), not the system radio.
wifi_state() { open_settings $1 @string/s_net >/dev/null && ui $1 state @string/net_wifi_title; to_root $1 >/dev/null }
set_wifi() {  # role on|off
  open_settings $1 @string/s_net >/dev/null && ui $1 toggle @string/net_wifi_title $2; local rc=$?
  to_root $1 >/dev/null; return $rc
}

# Seconds until a line of <role>'s journal matching <regex> is stamped after
# <after-ms> (a `journal_mark`); sets JSECS and JLINE (the line), exit 1 and
# both empty on timeout. PC clock from the call, ±1 poll (0.5 s) plus an adb
# round trip. Not for `$(…)`: the two values are the caller's.
JSECS=""; JLINE=""
wait_jline() {  # role regex after-ms timeout-s
  local r=$1 rx=$2 after=${3:-0} t=$4 t0=$(now) l
  JSECS=""; JLINE=""
  while (( EPOCHREALTIME - t0 < t )); do
    l=$(sh_ $r run-as $PKG tail -n 400 files/logs/diag.log 2>/dev/null \
      | command grep -E '^[0-9]+ ' | awk -v a=${after:-0} '$1>a' | command grep -m1 -E -- "$rx")
    if [[ -n $l ]]; then JLINE=$l; JSECS=$(secs_since $t0); return 0; fi
    sleep 0.5
  done
  return 1
}
jms() { print -r -- ${1%% *} }  # the ms stamp of a journal line

# Min's own Bluetooth (TASK-821 K2: the debug build's StandReceiver), not the
# system radio. `am broadcast` reports "completed" with no receiver too (a
# release build), so the switch counts only when Min's journal writes
# `stand: ble=<on>`; exit 1 otherwise.
set_ble() {  # role on|off
  local r=$1 on=false m
  [[ $2 == on ]] && on=true
  m=$(journal_mark $r)
  sh_ $r am broadcast -a org.min.android.debug.STAND -n $PKG/.debug.StandReceiver \
    --es cmd ble --ez on $on >/dev/null
  wait_jline $r "stand: ble=$on " "$m" $(cfg ble_switch_s 15)
}

# Type <text> in the chat with <name> (Chats tab) and send it. SEC-15: an
# unverified contact asks once, "Send anyway" answers it.
send_text() {  # role name text
  local r=$1
  open_tab $r @string/tab_chats >/dev/null && ui $r tap "$2" --timeout 5 >/dev/null || return 1
  ui $r tap @string/chat_input --timeout 5 >/dev/null && ui $r type "$3" >/dev/null && settle $r 1
  ui $r tapdesc @string/chat_send_cd --timeout 5 >/dev/null || return 1
  sleep 1
  ui $r tap @string/sec_send_anyway >/dev/null
  return 0
}

one_link() {  # role -> min://intro?…; the clipboard is read back through the Scan tab
  open_tab $1 @string/tab_nearby >/dev/null
  ui $1 tapdesc @string/nearby_add_contact --timeout 5 >/dev/null || ui $1 tap @string/nearby_add_contact --timeout 5 >/dev/null
  ui $1 tap @string/card_link --timeout 8 >/dev/null; sleep 1
  ui $1 tap @string/card_tab_scan --timeout 5 >/dev/null
  ui $1 tap @string/card_link_paste --timeout 8 >/dev/null; sleep 1
  ui $1 dump | command grep -oE "min://intro\?[^']+" | sed -n 1p
  ui $1 back >/dev/null
}
take_link() {  # role link
  sh_ $1 am start -a android.intent.action.VIEW -d "'$2'" $PKG >/dev/null
  # Somebody already saved is taken without the question.
  ui $1 tap @string/intro_link_confirm_add --timeout 8 >/dev/null; ui $1 has @string/intro_link_confirmed --timeout 15 >/dev/null
  local rc=$?; ui $1 back >/dev/null; return $rc
}

# Seconds until the row of <name> on the Contacts tab says "nearby" (any link,
# or `ble`/`wifi`: over that link); empty on timeout. PC clock, ±1 dump (1–2 s).
near_secs() {  # role name any|ble|wifi timeout-s [t0]
  local r=$1 name=$2 how=$3 t=$4 t0=${5:-$(now)}
  open_tab $r @string/tab_nearby >/dev/null
  local refs='@string/nearby_presence_near|@string/nearby_presence_near_via'
  if [[ $how == ble || $how == wifi ]]; then
    ui $r rowhas "$name" @string/nearby_presence_near_via @string/nearby_link_$how --timeout $t >/dev/null || return
  else
    ui $r rowhas "$name" $refs --timeout $t >/dev/null || return
  fi
  secs_since $t0
}

# The phone's address: About -> Permanent address -> Show, read, Hide (it
# stays in this run's directory on the PC).
read_address() {
  local r=$1 a
  open_settings $r @string/s_about >/dev/null
  ui $r tap @string/about_address_show --scroll 4 >/dev/null; sleep 1
  a=$(ui $r dump | command grep -oE "t='([0-9a-f]{4}[ \\n]*){12}'" | tr -cd '0-9a-f')
  ui $r tap @string/about_address_hide >/dev/null
  to_root $r >/dev/null
  [[ ${#a} == 48 ]] && print -r -- $a
}

# ---------- the PC sends files (TASK-821 K3: min send --file/--image/--voice)
# The sender is a PC identity the phone holds as a contact: its card taken in
# (`min card-show --identity <sender> --link` -> `am start -d` on the phone),
# and one message from the phone to it while `min run --identity <sender>`
# runs, so the pair stands. The phone pulls a file from the sender over a
# Link: a sender it does not know leaves the pull waiting (PeerUnknown), and
# `min send --file` times out. The sender reaches the phone through a relay
# with transport on (`min run --listen`) at --set server=host:port.
# --set sender=<identity> (pc-send) --set server=… (127.0.0.1:4242)
# --set pc_name=<the sender's chat on the phone> --set to=<phone address>
pc_ready() {  # items... -> 0 when the PC side is set up; rows FAIL/SKIP otherwise
  local i
  if [[ ! -x $MIN_BIN ]]; then for i in "$@"; do vrow $i FAIL "нет $MIN_BIN" "min собран" "-"; done; return 1; fi
  if ! has_cfg pc_name; then skip_rows "нужно --set pc_name=… (чат отправителя на телефоне)" "$@"; return 1; fi
  has_cfg to || CFG[to]=$(read_address A)
  if [[ -z $(cfg to) ]]; then for i in "$@"; do vrow $i FAIL "нет адреса телефона" "--set to=…" "About→Permanent address"; done; return 1; fi
  print -r -- "$(cfg to)" > $(dir_of A)/address.txt
}
pc_send() {  # log min-send-args... -> `min send` in the background; $! is its pid
  local log=$1; shift
  $MIN_BIN send --identity $(cfg sender pc-send) --server $(cfg server 127.0.0.1:4242) --to $(cfg to) "$@" > $log 2>&1 &
}
gen_file() {  # path MiB -> a file of random bytes (never a personal file)
  head -c $(( $2 * 1048576 )) /dev/urandom > $1
}
open_chat() {  # role name
  open_tab $1 @string/tab_chats >/dev/null && ui $1 tap "$2" --timeout 10 >/dev/null && sleep 2
}
# Seconds from t0 until the sender's log says the phone has the file whole
# (`downloaded  :`); empty when `min send` ended without it or on timeout.
downloaded_secs() {  # log pid t0 timeout-s
  local log=$1 pid=$2 t0=$3 t=$4
  while (( EPOCHREALTIME - t0 < t )); do
    command grep -q '^downloaded  :' $log 2>/dev/null && { secs_since $t0; return; }
    kill -0 $pid 2>/dev/null || { command grep -q '^downloaded  :' $log && secs_since $t0; return; }
    sleep 0.5
  done
}
# A file over the phone's auto-download threshold waits for a tap: tap the
# bubble's "Download · <size>" in the open chat. Exit 1 when it did not show.
tap_download() {  # role timeout-s
  ui $1 tap @string/file_download --timeout $2 >/dev/null
}
pss_kb() {  # role -> Min's TOTAL PSS in kB, empty when Min is not running
  sh_ $1 dumpsys meminfo $PKG | awk '/^ *TOTAL PSS:/{print $3; exit} /^ *TOTAL /{print $2; exit}'
}

# A value when the user named a threshold, PERSON otherwise; an empty value
# (the instrument read nothing) is a FAIL either way.
measure() {  # item value op threshold-key source
  local item=$1 value=$2 op=$3 key=$4 src=$5
  if [[ -z $value ]]; then judge $item "" $op ${CFG[$key]-0} "$src"
  elif has_cfg $key; then judge $item $value $op ${CFG[$key]} "$src"
  else vrow $item PERSON $value "порог не назначен (--set $key=…)" "$src"; fi
}

# Back to the tab bar of the main screen: start Min when it is not on top,
# otherwise step back until the tabs show. A system window over Min ("the camera
# is off" on a phone with the camera switched off) stays through a start; a
# stop of Min takes it away without a touch outside of Min.
to_root() {
  local r=$1 i
  for i in {1..6}; do
    if [[ $(ui $r fg) == 1 ]] || is_emu $r; then
      ui $r has @string/tab_settings >/dev/null && ui $r has @string/tab_chats >/dev/null && return 0
    fi
    if [[ $(ui $r fg) != 1 ]]; then (( i >= 3 )) && min_stop $r; min_start $r; sleep 3; else ui $r back >/dev/null; settle $r 1; fi
  done
  echo "to_root: tabs not reached on ${SER[$r]}"; return 1
}
open_tab() { to_root $1 && ui $1 tap $2 >/dev/null && settle $1 1.5 }
open_settings() {  # role row-ref
  open_tab $1 @string/tab_settings && ui $1 tap $2 --timeout 5 --scroll 4 >/dev/null && sleep 1.5
}

# Journal of Min: older segment first. `--set journal=a,b` names other files
# (relative to the app's data dir) — the arm with a wrong path.
pull_journal() {  # role out-file
  local r=$1 f=$2 p
  : > $f
  for p in ${(s:,:)$(cfg journal files/logs/diag.1.log,files/logs/diag.log)}; do
    sh_ $r run-as $PKG cat $p >> $f 2>/dev/null
  done
  # run-as prints its error on stdout through adb shell: keep only journal lines.
  python3 - $f <<'EOF'
import re, sys
p = sys.argv[1]
lines = [l for l in open(p, encoding="utf-8", errors="replace") if re.match(r"^\d+ ", l)]
open(p, "w", encoding="utf-8").writelines(lines)
EOF
}
journal_mark() {  # role -> ms of the journal's last line, empty when none
  local t=$(mktemp -p $OUT); pull_journal $1 $t; python3 $STAND/verdict.py jlast $t; rm -f $t
}

# Min-only snapshot on a phone; snap.sh on an emulator.
snap() {  # role label
  local r=$1 l=$2 d=$(dir_of $1)
  if is_emu $r; then zsh $STAND/snap.sh ${SER[$r]} $l $d >/dev/null; return; fi
  local o=$d/snap-${SER[$r]//[:\/]/_}-$l p=$(min_pid $r); mkdir -p $o
  print -r -- "pid=$p date=$(sh_ $r date +%s)" > $o/meta.txt
  [[ -n $p ]] && { sh_ $r cat /proc/$p/stat > $o/stat.txt; sh_ $r cat /proc/$p/status > $o/status.txt; }
  sh_ $r dumpsys meminfo $PKG > $o/meminfo.txt
  sh_ $r "run-as $PKG stat -c '%s %n' files/logs/diag.log files/logs/diag.1.log" > $o/journal.txt 2>&1
}

# ---------- frame (plan §2.1 step 1) ----------------------------------------
build_sha() {  # role -> GIT_SHA from About's "Build" row
  local r=$1
  local i sha=""
  open_settings $r @string/s_about >/dev/null || return
  # The screen may still be sliding in: look again until the row reads.
  for i in 1 2 3; do
    ui $r has @string/about_build --timeout 5 >/dev/null
    sha=$(ui $r row @string/about_build | command grep -m1 -E '^[0-9a-f]{7,40}$')
    [[ -n $sha ]] && break
    sleep 1
  done
  print -r -- $sha
  to_root $r >/dev/null
}
frame() {
  local r fr="" ok=1 model sdk ver upd sha
  for r in ${(ko)SER}; do
    model=$(sh_ $r getprop ro.product.model); sdk=$(sh_ $r getprop ro.build.version.sdk)
    ver=$(sh_ $r "dumpsys package $PKG 2>/dev/null | grep -m1 versionName" | sed 's/.*=//')
    upd=$(sh_ $r "dumpsys package $PKG 2>/dev/null | grep -m1 lastUpdateTime" | sed 's/.*=//')
    sha=$(build_sha $r)
    [[ -z $model || -z $sdk || -z $ver || -z $upd || -z $sha ]] && ok=0
    fr+="$r=${SER[$r]} $model sdk$sdk v$ver upd=$upd sha=${sha:-?}; "
    print -r -- "${sha}" > $(dir_of $r)/git_sha.txt
    print -r -- "$sdk" > $(dir_of $r)/sdk.txt
  done
  (( ${#SER} )) || { vrow frame FAIL "нет устройств" - "--serial"; return }
  vrow frame $( ((ok)) && echo PASS || echo FAIL) "${fr%; }" "все поля" "getprop, dumpsys package, About→Build"
}
sdk_of() { cat $(dir_of $1)/sdk.txt }

# ---------- install (plan §2.1 step 2) --------------------------------------
install_apk() {  # role
  local r=$1 before after want got i
  before=$(sh_ $r "dumpsys package $PKG 2>/dev/null | grep -m1 lastUpdateTime")
  if is_emu $r; then $A -s ${SER[$r]} install -r -t $APK > $(dir_of $r)/install.log 2>&1
  else APK=$APK zsh -c "$ROOT/scripts/install-arm64.sh ${SER[$r]}" > $(dir_of $r)/install.log 2>&1 &
  fi
  for i in {1..$(cfg install_wait_s 300)}; do
    after=$(sh_ $r "dumpsys package $PKG 2>/dev/null | grep -m1 lastUpdateTime")
    [[ -n $after && $after != $before ]] && break
    (( i == 10 )) && echo ">>> подтверди установку на ${SER[$r]}, если телефон спрашивает"
    sleep 1
  done
  wait
  if [[ $after == $before ]]; then vrow install-$r FAIL "lastUpdateTime не сменился" "смена" "dumpsys package"; return 1; fi
  min_start $r; sleep 4
  got=$(build_sha $r)
  want=$(cfg expect_sha ${${APK:t}[(ws:-:)3]%.apk})
  if [[ -z $got ]]; then vrow install-$r FAIL "прибор пуст" "sha=$want" "About→Build"
  elif [[ ! $want =~ '^[0-9a-f]+$' ]]; then vrow install-$r PERSON "sha=$got" "имя APK без sha (--set expect_sha=…)" "About→Build"
  elif [[ $got == $want* || $want == $got* ]]; then vrow install-$r PASS "sha=$got" "sha=$want" "About→Build vs APK name"
  else vrow install-$r FAIL "sha=$got" "sha=$want" "About→Build vs APK name"; fi
}

# ---------- collect (plan §2.1 step 5) --------------------------------------
collect() {
  local r d p
  for r in ${(ko)SER}; do
    d=$(dir_of $r)
    pull_journal $r $d/journal.txt
    p=$(min_pid $r)
    if [[ -n $p ]]; then sh_ $r logcat -d --pid=$p -T "'${T0_DEV[$r]}'" > $d/logcat.txt 2>&1; fi
    snap $r after
  done
}

# ---------- run ----------------------------------------------------------------
typeset -A T0_DEV
ROLES=(A)          # a scene may widen this
SCENE_OWNS_INSTALL=0
source $STAND/scenes/$SCENE.sh

# A single attached device stands in for role A when none was named.
if (( ! ${#SER} )); then
  s=$($A devices | awk 'NR>1 && $2=="device"{print $1}')
  [[ $(print -r -- $s | command grep -c .) == 1 ]] && SER[A]=$s
fi
for r in ${(ko)SER}; do mkdir -p $(dir_of $r); done
{
  echo "scene=$SCENE out=$OUT start=$(date -Is)"
  for r in ${(ko)SER}; do is_emu $r && { echo "air=virtual (netsim): not a phone verdict"; break; }; done
  for r in ${(ko)SER}; do echo "$r=${SER[$r]}"; done
  for k in ${(ko)CFG}; do echo "set $k=${CFG[$k]}"; done
} > $OUT/meta.txt

frame
if [[ -n $APK && $SCENE_OWNS_INSTALL == 0 ]]; then
  for r in ${(ko)SER}; do install_apk $r; done
fi
for r in ${(ko)SER}; do
  T0_DEV[$r]=$(sh_ $r "date +'%m-%d %H:%M:%S.000'")
  snap $r before
done
T0=$(now)
scene_run
collect
python3 $STAND/verdict.py finish $V
rc=$?
echo "out: $OUT"
exit $rc
