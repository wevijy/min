# SPDX-License-Identifier: Apache-2.0
# Long run (TASK-821): three emulators write to each other while the run cuts
# links and stops Min at random; at the end every message must be in its
# recipient's chat, once. Emulators only: it switches the system's airplane
# mode and kills the app.
# Needs `emu.sh up 3`, install, onboard, pair and hello done before.
# --set minutes=60; seed=<number>; settle_s=900 (time to deliver what waits).
#
# Written: sent.tsv (id, from, to, unix s, sent|failed), events.tsv (what was
# done to whom), missing.tsv and twice.tsv (per message). Text of a message:
# `sk<seed>x<id>x`; the closing x keeps id 1 from matching id 10. Only sends
# whose tap on Send went through are counted against.
# Live control: a chat where no marker at all was read is a broken reader and
# FAILs as that, not as "everything lost".
# Arm that must go red: --set drop=1 (one message nobody sent is counted sent).
typeset -A NAME WIFI BLE MARK; NAME=(A StandA B StandB R StandR)
ev() { print -r -- "$(date +%s)	$1	$2" >> $OUT/events.tsv }
pick() { REPLY=${@[$(( RANDOM % $# + 1 ))]} }

send() {  # from to
  ID=$(( ID + 1 )); local ok=sent
  send_text $1 $NAME[$2] "sk${SEED}x${ID}x" || ok=failed
  print -r -- "$ID	$1	$2	$(date +%s)	$ok" >> $OUT/sent.tsv
}
disturb() {  # one change to one device
  local r x; pick $ROLES; r=$REPLY
  case $(( RANDOM % 7 )) in
    0) x=$([[ $WIFI[$r] == on ]] && echo off || echo on); set_wifi $r $x >/dev/null; WIFI[$r]=$x; ev $r wifi-$x ;;
    1) x=$([[ $BLE[$r] == on ]] && echo off || echo on); set_ble $r $x; BLE[$r]=$x; ev $r ble-$x ;;
    2) min_stop $r; ev $r stop; sleep $(( RANDOM % 40 )); min_start $r; BLE[$r]=on; ev $r start ;;
    3) sh_ $r run-as $PKG kill -9 $(min_pid $r); ev $r kill9; sleep 3; min_start $r; BLE[$r]=on; ev $r start ;;
    4) sh_ $r input keyevent KEYCODE_HOME; ev $r home ;;
    5) sh_ $r cmd connectivity airplane-mode enable; ev $r airplane-on; sleep $(( 10 + RANDOM % 60 ))
       sh_ $r cmd connectivity airplane-mode disable; ev $r airplane-off ;;
    6) sleep $(( RANDOM % 90 )); ev $r quiet ;;
  esac
}
# Min keeps two journal segments of limited size, so the
# run collects them as it goes; lines are stamped, so the union without repeats is the whole.
gather() { local r; for r in $ROLES; do
  pull_journal $r $(dir_of $r)/part.txt
  cat $(dir_of $r)/part.txt >> $(dir_of $r)/parts.txt; sort -u $(dir_of $r)/parts.txt -o $(dir_of $r)/parts.txt
done }
# Every marker of this run in the open chat, scrolling back to the first one.
markers() {  # role -> "id count" lines: the most copies of an id on one screen
  python3 - $A $SER[$1] $SEED ${=$(sh_ $1 wm size | awk -F'[ x]' '/Physical/{print $3, $4}')} <<'EOF'
import collections, re, subprocess, sys, time
adb, ser, seed, w, h = *sys.argv[1:4], int(sys.argv[4]), int(sys.argv[5])
best, idle = collections.Counter(), 0
for _ in range(400):
    out = subprocess.run([sys.executable, "scripts/stand/ui.py", ser, "dump"], capture_output=True, text=True).stdout
    # A bubble shows its text once as t='…'; its description repeats it.
    now = collections.Counter(re.findall(r"\bt='[^']*?sk%sx(\d+)x" % seed, out))
    before = dict(best)
    for k, n in now.items():
        best[k] = max(best[k], n)
    idle = idle + 1 if dict(best) == before else 0
    if idle >= 6:
        break
    subprocess.run([adb, "-s", ser, "shell", "input", "swipe",
                    str(w // 2), str(h * 35 // 100), str(w // 2), str(h * 65 // 100), "300"])
    time.sleep(0.7)
for k, n in best.items():
    print(k, n)
EOF
}

scene_run() {
  local r t f i id at n miss want got MIN=$(cfg minutes 60)
  SEED=$(cfg seed $(date +%s)); RANDOM=$SEED
  ROLES=(A B R)
  for r in $ROLES; do
    { have $r && is_emu $r } || { skip_rows "needs three emulators (A, B, R)" soak; return; }
    WIFI[$r]=on BLE[$r]=on MARK[$r]=$(journal_mark $r)
  done
  ID=0; local t0=$(date +%s); local GOT=$t0; local END=$(( t0 + MIN * 60 ))
  print -r -- "seed $SEED minutes $MIN start $t0" > $OUT/run.txt
  while (( $(date +%s) < END )); do
    for i in {1..$(( RANDOM % 3 + 1 ))}; do
      pick $ROLES; f=$REPLY; pick ${ROLES:#$f}; send $f $REPLY
    done
    disturb
    (( $(date +%s) - GOT >= 600 )) && { gather; GOT=$(date +%s); }
  done
  # Everything back, then time to deliver what waits.
  for r in $ROLES; do
    sh_ $r cmd connectivity airplane-mode disable; min_start $r; sleep 2
    set_wifi $r on >/dev/null; set_ble $r on
  done
  ev all restored; sleep $(cfg settle_s 900)

  [[ $(cfg drop 0) == 1 ]] && print -r -- "0	A	B	$(date +%s)	sent" >> $OUT/sent.tsv
  : > $OUT/missing.tsv; : > $OUT/twice.tsv
  for t in $ROLES; do for f in ${ROLES:#$t}; do
    want=$(awk -F'\t' -v f=$f -v t=$t '$2==f && $3==t && $5=="sent"' $OUT/sent.tsv | command grep -c .)
    got=$OUT/got-$f-$t.txt; : > $got
    open_tab $t @string/tab_chats >/dev/null && ui $t tap $NAME[$f] --timeout 8 >/dev/null && sleep 2 && markers $t > $got
    # The chat holds both directions; only what f sent counts here.
    awk -F'\t' -v f=$f -v t=$t '$2==f && $3==t && $5=="sent"{print $1"\t"$4}' $OUT/sent.tsv | while IFS=$'\t' read id at; do
      n=$(awk -v i=$id '$1==i{print $2}' $got)
      [[ -z $n ]] && print -r -- "$id	$f	$t	$at" >> $OUT/missing.tsv
      [[ ${n:-0} -gt 1 ]] && print -r -- "$id	$f	$t	$at	$n" >> $OUT/twice.tsv
    done
    miss=$(awk -F'\t' -v f=$f -v t=$t '$2==f && $3==t' $OUT/missing.tsv | command grep -c .)
    (( want == 0 )) && continue
    [[ -s $got ]] || miss=""
    judge soak-$f-$t-missing "$miss" eq 0 "chat with $NAME[$f] at $NAME[$t]; sent $want, missing.tsv"
  done; done
  judge soak-twice "$(command grep -c . $OUT/twice.tsv)" eq 0 "copies of one message in a chat, twice.tsv"
  gather
  for r in $ROLES; do
    f=$(dir_of $r)/parts.txt
    jcount soak-$r-crash $f 'E crash: uncaught|panicked' eq 0 --after-ms "$MARK[$r]"
    jcount soak-$r-unreadable $f 'that do not decrypt were|a newer Min sealed were' eq 0 --after-ms "$MARK[$r]"
    adbs $r logcat -d -b crash > $(dir_of $r)/crash-buffer.txt
  done
}
