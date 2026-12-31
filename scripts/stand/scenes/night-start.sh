# SPDX-License-Identifier: Apache-2.0
# Night, evening half (TASK-624 AC#3, 66, 579/614; plan §3 session 4, §7 answer 5).
# The phone stays on its own charger, adb over Wi-Fi; the runner is not
# attached at night. The PC sends a message every_s (3600 s) count times
# (10) through its node: start it first, e.g.
#   target/debug/min run --identity pc --ble --seconds 0      (BLE neighbour)
# and a TCP listener the sender can reach (`--set server=host:port`).
# --set to=<the phone's address, 48 hex; read from About when not given> --set sender=<PC identity> (default pc-night)
# --set server=<host:port> (default 127.0.0.1:4242)
# The phone must show the sender's messages in a chat named --set pc_name=…
# (checked in the morning by night-check).
# Recorded: the journal's last ms, Min's batterystats, battery level and plug
# state (counted on the phone), the sender's log. Morning: scene night-check
# --set night=<this run's directory>.
# The phone's address, when --set to is not given: read_address (lib.sh).
scene_run() {
  local d=$(dir_of A) id=$(date +%m%d%H%M)
  if ! attached A; then skip_rows "needs a phone" night-start; return; fi
  has_cfg to || CFG[to]=$(read_address A)
  if [[ -z $(cfg to) ]]; then vrow night-start FAIL "no address of the phone" "--set to=…" "About→Permanent address"; return; fi
  print -r -- "$(cfg to)" > $d/address.txt
  pull_journal A $d/evening-journal.txt
  python3 $STAND/verdict.py jlast $d/evening-journal.txt > $d/evening-ms.txt
  sh_ A dumpsys batterystats $PKG > $d/evening-batterystats.txt
  sh_ A "dumpsys battery | grep -E '^ *(level|AC powered|USB powered|Wireless powered):'" > $d/evening-battery.txt
  print -r -- "$id" > $OUT/night-id.txt
  date +%s > $OUT/night-t0.txt
  if [[ ! -x $MIN_BIN ]]; then vrow night-sender FAIL "no $MIN_BIN" "min is built" "-"; return; fi
  setsid nohup zsh $STAND/night-send.sh $OUT $MIN_BIN "$(cfg sender pc-night)" "$(cfg server 127.0.0.1:4242)" "$(cfg to)" $id $(cfg count 10) $(cfg every_s 3600) > $OUT/night-send.log 2>&1 < /dev/null &
  sleep 2
  if kill -0 $! 2>/dev/null; then vrow night-sender PASS "pid $!" "started" "$OUT/night-send.log"
  else vrow night-sender FAIL "did not start" "started" "$OUT/night-send.log"; fi
  echo ">>> leave the phone on its own battery, Min in the background; in the morning: scene.sh night-check --set night=$OUT"
}
