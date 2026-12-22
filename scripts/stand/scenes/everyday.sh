# SPDX-License-Identifier: Apache-2.0
# Everyday steps no other scene walks (TASK-821), on two emulators that hold
# each other as contacts:
#   859  A renames the contact: the chat list shows the given name, still does
#        after B's announce and after Min restarted at A, and B does not learn it;
#   857  the phone's Wi-Fi goes off (Min's switch stays on): the Contacts
#        tab stops naming Wi-Fi within wifi_line_s (30), and names it again after.
#   473  the phone's Bluetooth goes off: the neighbours leave A's Bluetooth
#        links within ble_off_s (60), and come back after it goes on with Min
#        not restarted (the same pid).
# Emulators only: 857 and 473 switch the system's radios.
# --set peer_A=<B's name as A shows it> peer_B=<A's name as B shows it>;
# items=859,857,473; alias=MyFriend. Arm that must go red: --set alias_seen=Nobody.
secs_has() {  # role text timeout -> seconds until it is on screen, empty when not
  local t0=$(now); ui $1 has "$2" --timeout $3 >/dev/null && secs_since $t0
}
rename_to() {  # role shown-name new-name
  local r=$1
  open_tab $r @string/tab_chats >/dev/null
  ui $r tap "$2" --timeout 5 >/dev/null && ui $r tap "$2" --timeout 5 >/dev/null || return 1
  ui $r tap @string/chat_rename_contact --timeout 5 --scroll 4 >/dev/null || ui $r tapdesc @string/chat_rename_contact --timeout 3 >/dev/null || return 1
  # The dialog opens with no keyboard: without a tap on its field the text goes nowhere.
  sleep 1; ui $r tap "$2" --timeout 5 >/dev/null || return 1
  sleep 1; sh_ $r input keyevent KEYCODE_MOVE_END
  sh_ $r input keyevent ${(z)$(printf 'KEYCODE_DEL %.0s' {1..40})}
  sh_ $r input text "$3"; sleep 1
  ui $r has "$3" --timeout 5 >/dev/null || return 1  # typed, before Save
  ui $r tap @string/chat_rename_save --timeout 5 >/dev/null
}
scene_run() {
  local seen m
  if ! attached A B || ! is_emu A || ! is_emu B || ! has_cfg peer_A || ! has_cfg peer_B; then
    skip_rows "нужны два эмулятора и --set peer_A=… peer_B=…" 859 857 473; return
  fi
  local alias=$(cfg alias MyFriend); seen=$(cfg alias_seen $alias)
  if [[ $(cfg items 859,857,473) == *859* ]]; then
    if ! rename_to A "$(cfg peer_A)" $alias; then vrow 859-rename FAIL "не переименован" "экран контакта" "UI of ${SER[A]}"
    else
      open_tab A @string/tab_chats >/dev/null
      judge 859-shown "$(secs_has A $seen 10)" le 10 "A Chats tab names B '$seen'"
      m=$(journal_mark A); min_stop B; min_start B
      wait_jline A 'min_node::node: peer connected' "$m" 120; sleep 20
      open_tab A @string/tab_chats >/dev/null
      judge 859-after-announce "$(secs_has A $seen 10)" le 10 "A Chats tab after B came back and announced"
      min_stop A; min_start A; sleep 5; open_tab A @string/tab_chats >/dev/null
      judge 859-after-restart "$(secs_has A $seen 20)" le 20 "A Chats tab after a restart"
      open_tab B @string/tab_chats >/dev/null
      judge 859-not-told "$(ui B count $alias)" eq 0 "B Chats tab: A's name for B is nowhere there"
      open_tab A @string/tab_chats >/dev/null; rename_to A $alias "$(cfg peer_A)" || echo "name not put back"
    fi
  fi
  if [[ $(cfg items 859,857,473) == *857* ]]; then
    open_tab A @string/tab_nearby >/dev/null
    judge 857-before "$(secs_has A @string/contacts_radio_both 40)" le 40 "A Contacts tab names Wi-Fi and Bluetooth (control)"
    sh_ A svc wifi disable
    judge 857-wifi-off "$(secs_has A @string/contacts_radio_ble $(( $(cfg wifi_line_s 30) + 30 )))" le $(cfg wifi_line_s 30) "A Contacts tab names Bluetooth alone after the phone's Wi-Fi went off"
    sh_ A svc wifi enable
    judge 857-wifi-back "$(secs_has A @string/contacts_radio_both 90)" le 90 "A Contacts tab names both after it came back"
  fi
  if [[ $(cfg items 859,857,473) == *473* ]]; then
    local pid=$(min_pid A)
    judge 473-before "$(near_secs A "$(cfg peer_A)" ble 60)" le 60 "A Contacts tab: B nearby over Bluetooth (control)"
    m=$(journal_mark A); sh_ A svc bluetooth disable
    wait_jline A 'nearby left .*link=BLE ' "$m" $(( $(cfg ble_off_s 60) + 30 ))
    judge 473-ble-off "$JSECS" le $(cfg ble_off_s 60) "A journal 'nearby left … link=BLE' after the phone's Bluetooth went off"
    m=$(journal_mark A); sh_ A svc bluetooth enable
    wait_jline A 'min_node::node: peer connected addr=Ble' "$m" 120
    judge 473-ble-back "$JSECS" le 120 "A journal 'peer connected addr=Ble' after it came back"
    judge 473-near-back "$(near_secs A "$(cfg peer_A)" ble 60)" le 60 "A Contacts tab: B nearby over Bluetooth again"
    judge 473-same-process "$([[ -n $pid && $(min_pid A) == $pid ]] && echo 1 || echo 0)" eq 1 "Min's pid at A is the one from before"
  fi
}
