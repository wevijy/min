# SPDX-License-Identifier: Apache-2.0
# Reports from every phone (run sheet, session 2, last item; plan §3).
# The journal is read through run-as: "Send report" opens the system share
# sheet, which is outside Min. The scene judges that a journal was read
# (`journal_min_lines`, default 1); crashes in it go to a person.
# Arms: --set journal_min_lines=1000000000 (unreachable) and
#       --set journal=files/logs/none.log (wrong path) must both FAIL.
scene_run() {
  local r d n c
  for r in ${(ko)SER}; do
    d=$(dir_of $r)
    pull_journal $r $d/report-journal.txt
    jcount journal-$r $d/report-journal.txt '.' ge $(cfg journal_min_lines 1) --source "journal of ${SER[$r]}"
    n=$(python3 $STAND/verdict.py jlines $d/report-journal.txt)
    c=$(command grep -c 'E crash: uncaught' $d/report-journal.txt)
    (( n > 0 )) && vrow crashes-$r PERSON $c "смотрит человек" "journal /E crash: uncaught/ in $d/report-journal.txt"
  done
}
