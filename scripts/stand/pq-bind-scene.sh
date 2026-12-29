#!/usr/bin/env zsh
# SPDX-License-Identifier: Apache-2.0
# pq-bind-scene.sh <bob-name> <out-prefix> — TASK-386 stand scene.
# Fresh Bob, seen by Alice, then stopped; Alice opens the chat (CORE_ONLY);
# Bob restarts, his bundle binds; dump the header without reopening.
set -u
cd "${0:A:h}/../.."
A=${ADB:-$HOME/Android/Sdk/platform-tools/adb}
APK=android/app/build/outputs/apk/debug/app-debug.apk
NAME=$1; OUT=$2
ua() { python3 scripts/stand/ui.py emulator-5554 "$@"; }
ub() { python3 scripts/stand/ui.py emulator-5556 "$@"; }
launch_b() { $A -s emulator-5556 shell monkey -p org.min.android -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1; }

$A -s emulator-5556 uninstall org.min.android >/dev/null
$A -s emulator-5556 install $APK >/dev/null || { echo INSTALL_FAIL; exit 1; }
launch_b; sleep 3
ub tap ALLOW
ub tap 'Your name'; $A -s emulator-5556 shell input text $NAME; $A -s emulator-5556 shell input keyevent 111
ub tap 'Get started'; sleep 2
ub tap 'I wrote it down'; sleep 2
ub tap Settings; ub tap Network; ub tap Wi-Fi; sleep 2
ub tap ALLOW
echo "bob up $(date +%T)"

$A -s emulator-5554 shell input keyevent 4; sleep 1; ua tap Nearby >/dev/null
for i in $(seq 1 150); do
  ua dump > target/gate-logs/$OUT-near.txt
  command grep -q "'$NAME'" target/gate-logs/$OUT-near.txt && break
  sleep 2
done
command grep -q "'$NAME'" target/gate-logs/$OUT-near.txt || { echo NOT_NEARBY; exit 1; }
echo "alice sees $NAME $(date +%T)"

$A -s emulator-5556 shell am force-stop org.min.android
$A -s emulator-5554 logcat -c
# Message button of the row whose name is $NAME
XY=$(python3 - "$NAME" target/gate-logs/$OUT-near.txt <<'EOF'
import re, sys
name, path = sys.argv[1], sys.argv[2]
rows = [l for l in open(path)]
def box(l): return list(map(int, re.findall(r"\d+", l.split(" ")[0])))
y = None
for l in rows:
    if f"t='{name}'" in l: y = box(l)
for l in rows:
    if "t='Message'" in l and y:
        b = box(l)
        if b[1] - 60 <= y[1] <= b[3]:
            print((b[0] + b[2]) // 2, (b[1] + b[3]) // 2)
EOF
)
echo "tap Message at $XY"
$A -s emulator-5554 shell input tap ${=XY}
sleep 5
ua dump > target/gate-logs/$OUT-before.txt
echo "--- before (bob stopped) $(date +%T)"; command grep -n "Key still\|Online\|Offline\|$NAME" target/gate-logs/$OUT-before.txt

launch_b
echo "bob restarted $(date +%T)"
for i in $(seq 1 150); do
  $A -s emulator-5554 logcat -d > target/gate-logs/$OUT-alice.log
  command grep -q "peer is PQ-bound" target/gate-logs/$OUT-alice.log && break
  sleep 2
done
command grep -n "peer is PQ-bound" target/gate-logs/$OUT-alice.log
sleep 3
ua dump > target/gate-logs/$OUT-after.txt
echo "--- after bind $(date +%T)"; command grep -n "Key still\|Online\|Offline\|$NAME" target/gate-logs/$OUT-after.txt
echo SCENE_DONE
