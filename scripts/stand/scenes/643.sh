# SPDX-License-Identifier: Apache-2.0
# TASK-643 AC#3: a message crosses a relay between two radios, both ways:
#   A (Bluetooth only)  <->  R (Bluetooth and Wi-Fi)  <->  B (Wi-Fi only)
# A: Min's Wi-Fi off; B: Min's Bluetooth off (hook K2); R: both on. Each
# side's journal must carry the line of the message that came (hook K4):
# `received link=WIFI hops=1` at B, `received link=BLE hops=1` at A —
# `hops=1` is the relay; `hops=0` would be a direct path and FAILs.
# Live controls before the messages: `peer connected` over Bluetooth in A's
# journal and over Wi-Fi in B's, after the radios were set.
# The relay is a third phone (role R). The PC is not one yet: `min run --ble`
# runs a Bluetooth-only node and refuses `--auto` (crates/min-cli/src/main.rs:92,
# run_ble: MultiTransport of Iface::Ble alone), so it cannot pass BLE to Wi-Fi.
# --set peer_A=<B's name as A shows it> peer_B=<A's name as B shows it>;
# connect_s (120); deliver_s (120; threshold deliver_max_s — PERSON without).
# Arm that must go red: --set hops=0 (a direct path expected).
CONNECTED='min_node::node: peer connected'
scene_run() {
  local items=(643-a-to-b 643-b-to-a) r m s txt want=$(cfg hops 1)
  if ! ble_ready A B R; then
    skip_rows "needs a phone: A, B and a relay R (the PC is no bridge BLE↔Wi-Fi: min-cli main.rs:92)" $items
    return
  fi
  if ! has_cfg peer_A || ! has_cfg peer_B; then skip_rows "needs --set peer_A=… peer_B=…" $items; return; fi
  typeset -A was
  for r in A B R; do was[$r]=$(wifi_state $r); done
  set_wifi R on >/dev/null; set_ble R on
  # Radios off first, so the controls below see new connections.
  set_wifi A off >/dev/null; set_ble B off
  set_ble A off; set_wifi B off >/dev/null
  sleep $(cfg settle_s 5)
  local ma=$(journal_mark A) mb=$(journal_mark B)
  set_ble A on; set_wifi B on >/dev/null
  wait_jline A "$CONNECTED addr=Ble" "$ma"  $(cfg connect_s 120)
  judge 643-a-ble-up "$JSECS" le $(cfg connect_s 120) "A journal '$CONNECTED addr=Ble' (A Bluetooth only)"
  wait_jline B "$CONNECTED addr=Udp" "$mb" $(cfg connect_s 120)
  judge 643-b-wifi-up "$JSECS" le $(cfg connect_s 120) "B journal '$CONNECTED addr=Udp' (B Wi-Fi only)"
  # A -> B, then B -> A.
  for r in A B; do
    local to=$([[ $r == A ]] && echo B || echo A) link=$([[ $r == A ]] && echo WIFI || echo BLE)
    m=$(journal_mark $to); txt="stand643$(date +%s)"
    send_text $r "$(cfg peer_$r)" $txt || { vrow 643-${(L)r}-to-${(L)to} FAIL "not sent" "sent from the chat" "UI of ${SER[$r]}"; continue; }
    wait_jline $to "received link=$link hops=" "$m" $(cfg deliver_s 120)
    s=$JSECS
    measure 643-${(L)r}-to-${(L)to} "$s" le deliver_max_s "$to journal 'received link=$link' after $r sent"
    judge 643-${(L)r}-to-${(L)to}-hops "$(print -r -- $JLINE | command grep -oE 'hops=[0-9]+' | cut -d= -f2)" eq $want "$to journal: hops of the received line (1 = through R)"
  done
  for r in A B R; do [[ -n ${was[$r]} ]] && set_wifi $r ${was[$r]} >/dev/null; set_ble $r on; done
}
