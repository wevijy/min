# SPDX-License-Identifier: Apache-2.0
# TASK-856: 17 MB over Bluetooth, Min's Wi-Fi switched on a minute later —
# the download moves to Wi-Fi; the time, against Bluetooth alone (run sheet,
# session 2; plan §3).
# The sender must reach the phone over Bluetooth AND over Wi-Fi, and the PC
# cannot be that node: `min run` takes --ble or --listen/--auto/--server, not
# two at once (crates/min-cli/src/main.rs, the match on (server, listen, auto,
# ble)), and `min send` speaks TCP only. So the switch arm stays SKIP until a
# PC node carries both; the Bluetooth-alone arm runs on a phone with the PC
# as a BLE node: `min run --identity <sender> --ble` with the file typed into
# its chat (`/to`, `/file`, the same SendFile as `min send --file`).
# --set mb=17 --set ble_max_s=… (PERSON without it) --set wait_s=3600
scene_run() {
  local d=$(dir_of A) mb=$(cfg mb 17) wait=$(cfg wait_s 3600) f fifo pid t0 s="" was
  skip_rows "the PC has no BLE and Wi-Fi in one node (min run: --ble or --listen/--auto)" 856-switch
  if ! on_phones A; then skip_rows "needs a phone (BLE)" 856-ble; return; fi
  pc_ready 856-ble || return
  f=$OUT/stand-856-${mb}m.bin; gen_file $f $mb
  was=$(wifi_state A); set_wifi A off >/dev/null
  fifo=$OUT/856-chat.fifo; mkfifo $fifo
  RUST_LOG=info $MIN_BIN run --identity $(cfg sender pc-send) --ble --seconds $(( wait + 300 )) --files-dir $OUT/856-recv < $fifo > $d/856-pc-node.log 2>&1 &
  pid=$!
  exec {fd}>$fifo
  sleep 20
  open_chat A "$(cfg pc_name)"
  print -u $fd -r -- "/to $(cfg to)"
  print -u $fd -r -- "/file $f"
  if tap_download A 300; then
    t0=$(now)
    while (( EPOCHREALTIME - t0 < wait )); do
      command grep -q 'downloaded file' $d/856-pc-node.log && { s=$(secs_since $t0); break; }
      kill -0 $pid 2>/dev/null || break
      sleep 1
    done
  else
    vrow 856-tap FAIL "no Download button in 300 s" "a button in the chat" "chat dump, @string/file_download"
  fi
  exec {fd}>&-
  kill $pid 2>/dev/null; wait $pid 2>/dev/null
  measure 856-ble "$s" le ble_max_s "${mb} MiB over Bluetooth alone (Min Wi-Fi off): s from the tap to the PC chat's 'downloaded file'"
  [[ -n $was ]] && set_wifi A $was >/dev/null
  rm -f $f $fifo
}
