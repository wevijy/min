# SPDX-License-Identifier: Apache-2.0
# What survives a restart of Min, and blocking a contact (TASK-821; phone run
# 1, sections 6 and 7), two devices that hold each other as contacts:
#   block   A blocks B: B leaves A's Chats and stands under "Blocked"; what B
#           writes neither notifies A nor shows;
#   863     a blocked contact's link is refused, and taken after "Unblock";
#           then texts go both ways again (the block erased the pair's secret);
#   909     until that exchange A's chat with B says that cards are needed;
#   875     A's "Sent" and "Messages received" are not zero, and are not
#           smaller after Min was stopped and started;
#   866     A writes, Min at B is stopped while the text is unread and started
#           again; B opens the chat: the receipt is at A within read_s (60).
# --set peer_A=<B's name as A shows it> --set peer_B=<A's name as B shows it>
# Arm that must go red: --set noblock=1 (the Block press is left out).
lines_after() {  # role ms text -> journal lines with it since
  sh_ $1 run-as $PKG tail -n 2000 files/logs/diag.log | awk -v a=${2:-0} -v t="$3" '$1>a && index($0,t)' | wc -l
}
metric() {  # role ref -> the number in that row of About
  ui $1 row $2 | command grep -m1 -E '^[0-9]+$'
}
scene_run() {
  local a=$(cfg peer_A) b=$(cfg peer_B) quiet=$(cfg quiet_s 10) x=b$(( EPOCHSECONDS % 100000 )) m rx tx l
  if ! attached A B || [[ -z $a || -z $b ]]; then
    skip_rows "needs two phones and --set peer_A=… peer_B=…" block 875 866; return
  fi
  # Both ways before the block: the text sent under it finds a live session.
  m=$(journal_mark A); send_text B "$b" ${x}first
  wait_jline A 'app_recv: received' "$m" 60; judge block-before "$JSECS" le 60 "journal A: B's text before the block (control)"
  l=$(one_link B); judge 863-link "${#l}" ge 100 "B: a one-time link, characters"
  if ! has_cfg noblock; then
    open_tab A @string/tab_chats >/dev/null; ui A long "$a" --timeout 5 >/dev/null; settle A 1
    ui A tap @string/chat_block_contact --timeout 5 >/dev/null; settle A 1
    ui A tap @string/chat_block_contact --timeout 5 >/dev/null; sleep 1
  fi
  open_tab A @string/tab_chats >/dev/null
  judge block-gone "$(ui A count "$a")" eq 0 "A Chats: no B"
  # The node still takes the text in; the person is not told. Silence counts
  # only once the text is there.
  m=$(journal_mark A); send_text B "$b" ${x}no
  wait_jline A 'app_recv: received' "$m" 60; judge block-came "$JSECS" le 60 "journal A: B's text is in (control)"
  sleep $quiet
  judge block-quiet "$(( $(lines_after A $m 'notification: missed=') + $(ui A count ${x}no) ))" eq 0 "A: neither a notification nor a row in Chats in $quiet s"
  sh_ A am start -a android.intent.action.VIEW -d "'$l'" $PKG >/dev/null
  ui A tap @string/intro_link_confirm_add --timeout 4 >/dev/null
  ui A has @string/intro_link_blocked --timeout 8 >/dev/null; judge 863-refused $? eq 0 "A: the link of a blocked contact is refused"
  open_settings A @string/s_privacy >/dev/null; ui A tap @string/s_blocked --timeout 5 --scroll 4 >/dev/null; settle A 1
  judge block-listed "$(ui A count "$a")" eq 1 "A Blocked: B is there"
  ui A tap @string/blocked_unblock --timeout 3 >/dev/null
  ui A has @string/blocked_empty --timeout 10 >/dev/null; judge block-unblocked $? eq 0 "A Blocked: empty"
  # The secret of the pair is erased by the block: a new exchange brings it back.
  to_root A >/dev/null; open_chat A "$a"
  ui A has @string/chat_no_pair_action --timeout 10 >/dev/null; judge 909-says $? eq 0 "A chat with B: exchange cards"
  to_root A >/dev/null; take_link A "$l"; judge 863-taken $? eq 0 "A: the same link is taken after Unblock"
  sleep 3; to_root A >/dev/null; open_chat A "$a"; sleep 2
  judge 909-gone "$(ui A count @string/chat_no_pair_action)" eq 0 "A chat with B: the line is gone after the exchange"
  m=$(journal_mark B); send_text A "$a" ${x}yes
  wait_jline B 'app_recv: received' "$m" 60; judge block-after-to "$JSECS" le 60 "journal B: A's text after the new exchange"
  m=$(journal_mark A); send_text B "$b" ${x}too
  wait_jline A 'notification: missed=|app_recv: received' "$m" 60; judge block-after-from "$JSECS" le 60 "journal A: B's text after the new exchange"

  send_text A "$a" ${x}count; sleep 2
  open_settings A @string/s_about >/dev/null; ui A has @string/about_metric_rx --timeout 5 >/dev/null
  rx=$(metric A @string/about_metric_rx) tx=$(metric A @string/about_metric_tx)
  judge 875-received "$rx" ge 1 "A About: Messages received"; judge 875-sent "$tx" ge 1 "A About: Sent"
  # The counts are written down now and then, not at every message.
  sleep $(cfg save_s 5); min_stop A; min_start A; sleep 4
  open_settings A @string/s_about >/dev/null; ui A has @string/about_metric_rx --timeout 5 >/dev/null
  judge 875-received-kept "$(metric A @string/about_metric_rx)" ge ${rx:-1} "the same after a restart"
  judge 875-sent-kept "$(metric A @string/about_metric_tx)" ge ${tx:-1} "the same after a restart"

  open_tab B @string/tab_chats >/dev/null; m=$(journal_mark B)
  send_text A "$a" ${x}read; wait_jline B 'app_recv: received' "$m" 60
  judge 866-came "$JSECS" le 60 "journal B: received (control)"
  m=$(journal_mark A)
  min_stop B; min_start B; sleep 3; open_chat B "$b"
  wait_jline A 'read receipt applied' "$m" $(cfg read_s 60); judge 866-read "$JSECS" le $(cfg read_s 60) "journal A: the receipt after B's restart"
  to_root A >/dev/null; to_root B >/dev/null
}
