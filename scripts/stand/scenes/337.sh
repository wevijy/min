# SPDX-License-Identifier: Apache-2.0
# TASK-337: a 1 GB file — the receiver's peak memory does not grow with the
# file's size (run sheet, session 3; plan §3). The PC sends each size with
# `min send --file` (K3; the PC side: pc_ready in lib.sh); the scene taps
# "Download" in the sender's chat and reads Min's TOTAL PSS
# (`dumpsys meminfo org.min.android`) once a second until the sender's log
# says the phone has the file whole. Rows: the peak per size, and the
# largest peak over the smallest.
# --set sizes_mb=100,1000 --set ratio_max=… (PERSON without it) --set wait_s=3600
# The files are made in the run's directory and removed after each send; the
# sender's sealed copy stays in its account until the phone has it (it is
# pinned for the recipient). Arm: --set ratio_max=0.
scene_run() {
  local d=$(dir_of A) wait=$(cfg wait_s 3600) mb f pid t0 s p peak first="" last="" n
  local -a sizes=(${(s:,:)$(cfg sizes_mb 100,1000)})
  if ! attached A; then skip_rows "needs a phone" 337-ratio; return; fi
  pc_ready 337-ratio || return
  for mb in $sizes; do
    f=$OUT/stand-337-${mb}m.bin; gen_file $f $mb
    if ! open_chat A "$(cfg pc_name)"; then vrow 337-peak-$mb FAIL "the chat did not open" "$(cfg pc_name)" "Chats"; rm -f $f; continue; fi
    pc_send $d/337-send-$mb.log --file $f --timeout $wait; pid=$!
    peak=""; n=0; s=""
    if tap_download A 180; then
      t0=$(now)
      while (( EPOCHREALTIME - t0 < wait )); do
        p=$(pss_kb A); [[ -n $p ]] && { (( n++ )); (( p > ${peak:-0} )) && peak=$p; print -r -- "$(secs_since $t0) $p" >> $d/337-pss-$mb.txt; }
        command grep -q '^downloaded  :' $d/337-send-$mb.log && { s=$(secs_since $t0); break; }
        kill -0 $pid 2>/dev/null || break
        sleep 1
      done
    fi
    kill $pid 2>/dev/null; wait $pid 2>/dev/null
    if [[ -z $s ]]; then vrow 337-peak-$mb FAIL "the file did not come whole (${n} samples)" "downloaded" "$d/337-send-$mb.log"
    elif (( n == 0 )); then vrow 337-peak-$mb FAIL "nothing read" "PSS" "dumpsys meminfo $PKG"
    else
      vrow 337-peak-$mb PERSON "${peak} kB in ${s} s, ${n} samples" "-" "dumpsys meminfo $PKG TOTAL PSS, 1/s, tap to 'downloaded'"
      [[ -z $first ]] && first=$peak; last=$peak
    fi
    rm -f $f
  done
  local ratio=""
  [[ -n $first && -n $last && ${#sizes} -ge 2 ]] && ratio=$(printf '%.2f' $(( 1.0 * last / first )))
  measure 337-ratio "$ratio" le ratio_max "peak PSS of ${sizes[-1]} MiB over ${sizes[1]} MiB"
}
