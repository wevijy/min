# SPDX-License-Identifier: Apache-2.0
# What two people do with a message (TASK-821; phone run 1, section 2): A and B
# hold each other as contacts, each step is pressed on A and read on B.
#   reply, react, edit, forward, delete for me, delete for everyone,
#   the disappearing mark (one message with a timer, one without),
#   the draft and the search (A alone).
# --set peer_A=<B's name as A shows it> --set peer_B=<A's name as B shows it>
# --set see_s=15   seconds until B's screen shows a step
# Arm that must go red: --set deaf=1 — Min's Wi-Fi and Bluetooth are off at B
# for the whole scene (on again after it), so B sees none of the steps.
on_screen() {  # role text -> seconds until it is there, empty on timeout
  local t0=$(now); ui $1 has "$2" --timeout $(cfg see_s 15) >/dev/null && secs_since $t0
}
off_screen() {
  local t0=$(now); ui $1 gone "$2" --timeout $(cfg see_s 15) >/dev/null && secs_since $t0
}
say() {  # role text: into the open chat
  ui $1 tap @string/chat_input --timeout 5 >/dev/null; ui $1 type "$2" >/dev/null; settle $1 1
  ui $1 tapdesc @string/chat_send_cd --timeout 5 >/dev/null; sleep 1
  ui $1 tap @string/sec_send_anyway >/dev/null
  ui $1 has "$2" --timeout 5 >/dev/null
}
act() {  # role text action: the message's menu, one row of it
  ui $1 long "$2" --timeout 5 >/dev/null && settle $1 1 && ui $1 tap "$3" --timeout 5 >/dev/null && settle $1 1
}
shows() { judge $1 "$(on_screen $2 "$3")" le $(cfg see_s 15) "$4" }
# How many marks "disappearing" stand from <text>'s bubble down to <next>'s
# (or to the end): the chat may hold marks of earlier runs above.
marks_of() {  # role text [next]
  local rx=$(python3 $STAND/ui.py ${SER[$1]} resolve @string/chat_ephemeral_badge | command grep -oE "'[^']+'" | tr -d "'" | paste -sd'|')
  ui $1 dump | awk -F'[][,]' -v t="t='$2" -v n="${3:+t='$3}" -v d="d='($rx)'" '
    index($0, t) { top = $3 } n != "" && index($0, n) { end = $3 } $0 ~ d { y[++k] = $3 }
    END { if (top == "") exit; for (i in y) if (y[i] >= top && (end == "" || y[i] < end)) c++; print c + 0 }'
}
scene_run() {
  local a=$(cfg peer_A) b=$(cfg peer_B) limit=$(cfg see_s 15) x=c$(( EPOCHSECONDS % 100000 )) n
  if ! attached A B || [[ -z $a || -z $b ]]; then
    skip_rows "needs two phones and --set peer_A=… peer_B=…" chat; return
  fi
  has_cfg deaf && { set_wifi B off; set_ble B off; }
  open_chat A "$a" && open_chat B "$b" || { vrow chat FAIL "the chat did not open" - "UI"; return }
  ui A has @string/chat_input --timeout 5 >/dev/null || { vrow chat FAIL "text is left in the input field" "an empty field" "UI of A"; return }

  say A ${x}one; shows chat-text B ${x}one "B: the text"
  if act A ${x}one @string/chat_reply; then say A ${x}re; fi
  shows chat-reply B ${x}re "B: the reply"
  judge chat-reply-quote "$(ui B count ${x}one)" eq 2 "B: the quoted text stands in the reply too"
  n=$(ui B count '🔥'); act A ${x}re '🔥'; sleep 2
  judge chat-react "$(( $(ui B count '🔥') - n ))" eq 1 "B: one reaction more than before"
  if act A ${x}re @string/chat_edit; then
    ui A tap ${x}re --timeout 5 >/dev/null; ui A type ${x}ed --replace >/dev/null; settle A 1
    ui A tap @string/chat_edit_save --timeout 5 >/dev/null
  fi
  shows chat-edit B ${x}ed "B: the new text"
  judge chat-edit-old "$(ui B has ${x}ed >/dev/null && ui B count ${x}re)" eq 0 "B: the old text is gone, the new one is there"
  if act A ${x}ed @string/chat_forward; then ui A tap "$a" --timeout 5 >/dev/null; sleep 2; fi
  open_chat A "$a"
  ui B has ${x}ed --timeout $limit >/dev/null; sleep 2
  judge chat-forward "$(ui B count ${x}ed)" eq 2 "B: the text and its forward"

  say A ${x}mine; shows chat-mine-came B ${x}mine "B: control, the text came"
  act A ${x}mine @string/chat_delete; ui A tap @string/chat_msg_delete_for_me --timeout 5 >/dev/null
  judge chat-delete-me "$(off_screen A ${x}mine)" le $limit "A: gone"
  sleep 3; judge chat-delete-me-only "$(ui B count ${x}mine)" ge 1 "B: still there"
  say A ${x}all; n=$(on_screen B ${x}all); judge chat-all-came "$n" le $limit "B: control, the text came"
  act A ${x}all @string/chat_delete; ui A tap @string/chat_msg_delete_for_everyone --timeout 5 >/dev/null
  judge chat-delete-all "${n:+$(off_screen B ${x}all)}" le $limit "B: came, and is gone"

  ephemeral_to A @string/chat_ephemeral_1h && say A ${x}e1
  ephemeral_to A @string/chat_ephemeral_off && say A ${x}e2
  judge chat-ephemeral-on "$(marks_of A ${x}e1 ${x}e2)" eq 1 "A: the message with a timer has the mark"
  judge chat-ephemeral-off "$(marks_of A ${x}e2)" eq 0 "A: the one after the timer went off has none"
  judge chat-ephemeral-both "$(( $(ui A count ${x}e1) + $(ui A count ${x}e2) ))" eq 2 "A: control, both messages are on screen"

  ui A tap @string/chat_input --timeout 5 >/dev/null; ui A type ${x}draft >/dev/null; settle A 1
  open_tab A @string/tab_chats >/dev/null
  judge chat-draft "$(ui A dump | command grep -c ${x}draft)" ge 1 "A: the draft in the chat list"
  open_chat A "$a"; judge chat-draft-kept "$(on_screen A ${x}draft)" le $limit "A: the draft in the field"
  ui A tap ${x}draft --timeout 5 >/dev/null; ui A type "" --replace >/dev/null
  judge chat-draft-cleared "$(on_screen A @string/chat_input)" le $limit "A: the field is empty for the next scene"
  to_root A >/dev/null; to_root B >/dev/null
  has_cfg deaf && { set_wifi B on; set_ble B on; }
}
ephemeral_to() {  # role choice: the chat's menu -> disappearing messages
  ui $1 tapdesc @string/chat_menu_cd --timeout 5 >/dev/null && settle $1 1 \
    && ui $1 tap @string/chat_ephemeral --timeout 5 >/dev/null && settle $1 1 \
    && ui $1 tap $2 --timeout 5 >/dev/null && settle $1 1
}
