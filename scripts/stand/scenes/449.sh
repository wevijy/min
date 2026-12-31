# SPDX-License-Identifier: Apache-2.0
# TASK-449: a file of 50 MB or more from the PC over Wi-Fi — the time until
# the phone has it (run sheet, session 2; plan §3). The PC sends it with
# `min send --file` (K3; the PC side: pc_ready in lib.sh). Over the phone's
# auto-download threshold the file waits for a tap, so the scene taps
# "Download" in the sender's chat and times from the tap to the sender's
# `downloaded` line — the phone's signed "have it whole", seen on the PC clock.
# Min's Wi-Fi switch is on for the scene and restored. On an emulator the
# link is its TCP to the PC (adb reverse), not Wi-Fi: the row says so.
# --set mb=50 --set time_max_s=… (PERSON without it) --set wait_s=1800
# Arm: --set time_max_s=0.
scene_run() {
  local d=$(dir_of A) mb=$(cfg mb 50) wait=$(cfg wait_s 1800) f pid t0 s was="" via
  if ! attached A; then skip_rows "needs a phone" 449-time; return; fi
  pc_ready 449-time || return
  f=$OUT/stand-449-${mb}m.bin; gen_file $f $mb
  if is_emu A; then via="emulator: TCP over adb reverse, not Wi-Fi"
  else via="Min's Wi-Fi on"; was=$(wifi_state A); set_wifi A on >/dev/null; fi
  if ! open_chat A "$(cfg pc_name)"; then vrow 449-time FAIL "the chat did not open" "$(cfg pc_name)" "Chats"; rm -f $f; return; fi
  pc_send $d/449-send.log --file $f --timeout $wait; pid=$!
  if tap_download A 180; then
    t0=$(now)
    s=$(downloaded_secs $d/449-send.log $pid $t0 $wait)
  else
    vrow 449-tap FAIL "no Download button in 180 s" "a button in the chat" "chat dump, @string/file_download"
  fi
  kill $pid 2>/dev/null; wait $pid 2>/dev/null
  measure 449-time "$s" le time_max_s "${mb} MiB: s from the tap on Download to 'downloaded' in min send's log; $via"
  [[ -n $was ]] && set_wifi A $was >/dev/null
  rm -f $f
}
