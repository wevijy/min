# SPDX-License-Identifier: Apache-2.0
# The one-time link works for one person (TASK-821; run sheet, session 2), on
# three emulators that hold each other as contacts. A and B delete R, R
# deletes both; R copies a one-time link:
#   onetime-first   A takes it and writes: the message arrives at R;
#   onetime-second  B takes the SAME link and writes: nothing arrives at R in
#                   quiet_s (90), and R's Chats tab has no B;
#   onetime-fresh   B takes a NEW link and writes: it arrives — the live
#                   control: B and the instrument were able to deliver;
#   onetime-names   R's requests name A and B, though R had deleted both
#                   (TASK-864): the name comes over the pair, once more.
# Emulators only: it deletes contacts. Leaves A and B without each other's
# chat with R as it was; run it last.
# --set skew_s=259200: R's clock is that many seconds ahead all through
# (TASK-871: a link works whatever the clocks say). Ahead only: this scene
# reads R's journal, whose old lines must stay in the past.
# Arm that must go red: --set fresh=1 (the "second" step gets a new link).
typeset -A NAME; NAME=(A StandA B StandB R StandR)
del_contact() {  # role name
  open_tab $1 @string/tab_chats >/dev/null
  ui $1 has "$2" --timeout 3 >/dev/null || return 0
  ui $1 tap "$2" --timeout 5 >/dev/null; sleep 1; ui $1 tap "$2" --timeout 5 >/dev/null; sleep 1
  ui $1 tap @string/chat_delete_contact --timeout 5 --scroll 6 >/dev/null; sleep 1
  ui $1 tap @string/chat_delete_confirm --timeout 5 >/dev/null; sleep 1
  open_tab $1 @string/tab_chats >/dev/null
  ! ui $1 has "$2" --timeout 1 >/dev/null
}
one_link() {  # role -> min://intro?…; the clipboard is read back through the Scan tab
  open_tab $1 @string/tab_nearby >/dev/null
  ui $1 tapdesc @string/nearby_add_contact --timeout 5 >/dev/null || ui $1 tap @string/nearby_add_contact --timeout 5 >/dev/null
  ui $1 tap @string/card_link --timeout 8 >/dev/null; sleep 1
  ui $1 tap @string/card_tab_scan --timeout 5 >/dev/null
  ui $1 tap @string/card_link_paste --timeout 8 >/dev/null; sleep 1
  ui $1 dump | command grep -oE "min://intro\?[^']+" | sed -n 1p
  sh_ $1 input keyevent 4
}
take_link() {  # role link
  sh_ $1 am start -a android.intent.action.VIEW -d "'$2'" $PKG >/dev/null
  # Somebody already saved is taken without the question.
  ui $1 tap @string/intro_link_confirm_add --timeout 8 >/dev/null; ui $1 has @string/intro_link_confirmed --timeout 15 >/dev/null
  local rc=$?; sh_ $1 input keyevent 4; return $rc
}
# <role> takes the link and writes to R -> seconds until R's journal has a message.
JOINED=""
join_and_write() {  # role link text timeout
  JOINED=""
  local m=$(journal_mark R)
  take_link $1 "$2" || { echo "$1 did not take the link"; return 1; }
  sleep 3; send_text $1 $NAME[R] $3 || { echo "$1 could not write"; return 1; }
  wait_jline R 'received link=' "$m" $4; JOINED=$JSECS
}
scene_run() {
  local r l l2 items=(onetime-first onetime-second onetime-fresh onetime-names)
  for r in A B R; do { have $r && is_emu $r } || { skip_rows "нужны три эмулятора" $items; return; }; done
  set_clock R $(cfg skew_s 0) || { vrow onetime-setup FAIL "часы R не переставлены" "$(cfg skew_s 0) с" "date at R"; return; }
  sleep 5
  for r in A B; do
    del_contact $r $NAME[R] && del_contact R $NAME[$r] || { vrow onetime-setup FAIL "контакт не удалён ($r, R)" "контакты удалены" "Chats"; return; }
  done
  sleep 5
  l=$(one_link R)
  (( ${#l} >= 100 )) || { vrow onetime-setup FAIL "ссылка не снята" "min://intro" "Scan tab of R"; return; }
  join_and_write A "$l" onetimefirst $(cfg deliver_s 90)
  judge onetime-first "$JOINED" le $(cfg deliver_s 90) "R journal 'received link=' after A took the link and wrote"
  l2=$l; [[ $(cfg fresh 0) == 1 ]] && l2=$(one_link R)
  sleep 10
  if join_and_write B "$l2" onetimesecond $(cfg quiet_s 90); then
    judge onetime-second "$([[ -n $JOINED ]] && echo 1 || echo 0)" eq 0 "R journal 'received link=' within $(cfg quiet_s 90) s after B took the used link and wrote"
    open_tab R @string/tab_chats >/dev/null
    judge onetime-second-unseen "$(ui R count $NAME[B])" eq 0 "R Chats tab: no B, no request from B"
  else vrow onetime-second PERSON "B не взял ссылку или не смог написать" "смотрит человек" "UI of B"; fi
  l=$(one_link R)
  join_and_write B "$l" onetimefresh $(cfg deliver_s 90)
  judge onetime-fresh "$JOINED" le $(cfg deliver_s 90) "R journal 'received link=' after B took a new link and wrote (control)"
  open_tab R @string/tab_nearby >/dev/null
  ui R has $NAME[B] --timeout 20 >/dev/null
  judge onetime-names "$(( $(ui R count $NAME[A]) + $(ui R count $NAME[B]) ))" eq 2 "R Contacts tab: requests named $NAME[A] and $NAME[B]"
}
