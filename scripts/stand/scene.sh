#!/usr/bin/env zsh
# SPDX-License-Identifier: Apache-2.0
# One stand scene, one call (TASK-821).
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
# naming a journal that is not there (`FAIL: nothing read`).
#
# Personal phones: only Min is touched — its screens while it is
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
A=${ADB:-$HOME/Android/Sdk/platform-tools/adb}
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

source $STAND/lib.sh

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
