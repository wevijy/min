# SPDX-License-Identifier: Apache-2.0
# A contact whose Min has just restarted (TASK-907), two devices that hold each
# other as contacts. n (8) times: Min at B is stopped and started, B writes A,
# A writes B; both texts are there within wait_s (5). Which of two Links stays
# used to hang on a random number, hence the rounds. Then A writes while B's
# Min is stopped, and the text is there within while_s (10) of its start
# (TASK-917): B, who raised the Link last, says nothing of itself.
# --set peer_A=<B's name as A shows it> --set peer_B=<A's name as B shows it>
# Arm that must go red: --set off=1 (B is not started again).
scene_run() {
  local a=$(cfg peer_A) b=$(cfg peer_B) w=$(cfg wait_s 5) ws=$(cfg while_s 10) x=r$(( EPOCHSECONDS % 100000 )) i m
  if ! attached A B || [[ -z $a || -z $b ]]; then
    skip_rows "needs two phones and --set peer_A=… peer_B=…" restart-from restart-to restart-while; return
  fi
  for i in {1..$(cfg n 8)}; do
    min_stop B
    m=$(journal_mark A)
    if ! has_cfg off; then min_start B; sleep 3; send_text B "$b" ${x}f$i; fi
    wait_jline A 'app_recv: received' "$m" $w; judge restart-from-$i "$JSECS" le $w "journal A: B's text after B's restart"
    m=$(journal_mark B); send_text A "$a" ${x}t$i
    wait_jline B 'app_recv: received' "$m" $w; judge restart-to-$i "$JSECS" le $w "journal B: A's text after B's restart"
    m=$(journal_mark B); min_stop B; send_text A "$a" ${x}w$i; has_cfg off || min_start B
    wait_jline B 'app_recv: received' "$m" $ws; judge restart-while-$i "$JSECS" le $ws "journal B: A's text written while B was stopped"
  done
  has_cfg off && min_start B
  to_root A >/dev/null; to_root B >/dev/null
}
