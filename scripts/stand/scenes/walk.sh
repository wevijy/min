# SPDX-License-Identifier: Apache-2.0
# TASK-424, the plan's fourth arm on emulators: B is carried out of range.
# Unlike `424`, B gets no chance to say goodbye: its emulator is killed, both
# radios fall silent at once, and A learns it from timeouts alone. Then B comes
# back (the emulator boots again with the same account) and must be nearby.
#   walk     Wi-Fi and Bluetooth, someone leaves home;
#   walkble  Bluetooth only (Min's Wi-Fi off at both), two people part outdoors.
# N tries an arm: seconds from the kill until A's journal has
# `nearby left … links=0`, i.e. B is off the list over every link.
# Live control: before the kill A lists B over every link of the arm.
# A try counts only if A's central link then ended with status=8, the radio's
# own timeout, and none with 19 or 21 (closed by the other side, powered off).
# netsim now and then says 21 for a killed emulator: that is a goodbye, not a
# walk-away, so the try is a `…-void` SKIP and is repeated; three in a row FAIL.
# The peripheral side writes status=0 for all of these and proves nothing.
# `…-back`: seconds from Min's start at B until A lists it again.
# Not shown here: a signal that fades and returns while the person walks.
# B must be an emulator with a disk of its own (`emu.sh`, STAND_KEEP), SKIP
# otherwise; no third emulator in the same air, A's line does not name the peer.
# --set peer_A=<B's name as A shows it>; arms=walk,walkble; n (5);
# leave_max_s (60, AC#2); connect_s (120); settle_s (10).
# Arm that must go red: --set leave_max_s=0.

b_qemu() { pgrep -f "qemu-system.* -port ${SER[B]#emulator-} " }
# Kill B's emulator / start it again exactly as it was started.
b_vanish() { adbs B shell sync; kill -9 $(b_qemu) }
b_return() {
  local i
  python3 - $OUT/b-start.json ${SER[B]} $OUT/b-boot.log <<'EOF'
import json, subprocess, sys
d = json.load(open(sys.argv[1]))
subprocess.Popen(d["cmd"], env=d["env"], stdin=subprocess.DEVNULL,
                 stdout=open(sys.argv[3], "ab"), stderr=subprocess.STDOUT, start_new_session=True)
EOF
  for i in {1..180}; do
    [[ $(sh_ B getprop sys.boot_completed 2>/dev/null) == 1 ]] && { sleep 3; sh_ B settings put global hide_error_dialogs 1; return 0; }
    sleep 1
  done
  return 1
}
save_start() {  # pid
  python3 - $1 $OUT/b-start.json <<'EOF'
import json, sys
rd = lambda n: [x.decode() for x in open(f"/proc/{sys.argv[1]}/{n}", "rb").read().split(b"\0") if x]
json.dump({"cmd": rd("cmdline"), "env": dict(x.split("=", 1) for x in rd("environ"))}, open(sys.argv[2], "w"))
EOF
  chmod 600 $OUT/b-start.json
}
ends_after() {  # ms status-regex -> how many of A's Bluetooth links ended so
  local f=$(dir_of A)/walk-j.txt
  pull_journal A $f
  awk -v a=${1:-0} -v s="BLE (central|peripheral): connection state=0 status=($2) " '$1>a && $0 ~ s' $f | command grep -c .
}
try_walk() {  # arm i -> 2: void, repeat it
  local item="$1-$2" how void=0 T=$(cfg leave_max_s 60) C=$(cfg connect_s 120) m s left t0 bye out
  for how in ${=LINKS[$1]}; do
    [[ -n $(near_secs A "$(cfg peer_A)" $how $C) ]] && continue
    vrow $item FAIL "no control: '$(cfg peer_A)' is not on Nearby at A ($how) in $C s" "control before B goes" "A Contacts tab"
    return 1
  done
  sleep $(cfg settle_s 10)
  m=$(journal_mark A)
  b_vanish
  wait_jline A 'nearby left .* links=0' "$m" $(( T + 120 ))
  s=$JSECS left=$(jms "$JLINE")
  bye=$(ends_after "$m" '19|21') out=$(ends_after "$m" 8)
  if [[ -n $s ]] && (( bye || ! out )); then
    void=1
    vrow $item-void SKIP "farewells $bye, radio timeouts $out: not a walk away, once more" "0 and ≥ 1" "A journal after the kill"
  else
    judge $item "$s" le $T "A journal /nearby left .* links=0/ from the kill of B's emulator; timeouts $out, goodbyes 0"
    [[ -n $s ]] && TIMES[$1]+="$s "
  fi
  b_return || { vrow $item-back FAIL "emulator B did not come up in 180 s" - "$OUT/b-boot.log"; return 1; }
  min_start B; t0=$(now)
  judge $item-back "$(near_secs A "$(cfg peer_A)" ${LINKS[$1]##* } $C $t0)" le $C "A Contacts tab, s from Min's start at B"
  (( void )) && return 2
  return 0
}
scene_run() {
  local arm i pid rc void; local -a arms=(${(s:,:)$(cfg arms walk,walkble)})
  typeset -gA TIMES LINKS=(walk "wifi ble" walkble ble)
  if ! attached A B || ! is_emu A || ! is_emu B; then skip_rows "needs two emulators" $arms; return; fi
  has_cfg peer_A || { skip_rows "needs --set peer_A=…" $arms; return; }
  pid=$(b_qemu)
  if [[ $(print -r -- $pid | command grep -c .) != 1 ]] || tr '\0' '\n' < /proc/$pid/cmdline | command grep -qx -- -read-only; then
    skip_rows "B has no disk of its own: STAND_KEEP=${SER[B]#emulator-} scripts/stand/emu.sh" $arms; return
  fi
  save_start $pid
  for arm in $arms; do
    if [[ $arm == walkble ]]; then set_wifi A off >/dev/null; set_wifi B off >/dev/null; fi
    i=1 void=0
    while (( i <= $(cfg n 5) )); do
      try_walk $arm $i; rc=$?
      case $rc in
        0) (( i++ )); void=0 ;;
        2) (( ++void < 3 )) || { vrow $arm-$i FAIL "three tries in a row with a farewell" "gone without a farewell" "A journal"; break } ;;
        *) break ;;
      esac
    done
    vrow $arm PERSON "seconds: ${TIMES[$arm]:-none}" "N=$(cfg n 5), the median is for a person" "PC clock to A's journal line"
    if [[ $arm == walkble ]]; then set_wifi A on >/dev/null; set_wifi B on >/dev/null; fi
  done
  rm -f $OUT/b-start.json
}
