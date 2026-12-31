# SPDX-License-Identifier: Apache-2.0
# Self-check of hook K4 (TASK-821 step 2) on one device: a cold start of Min
# writes `app … build g<sha>` with the build About shows (the frame's sha),
# and `history items=… ms=…` once the chats are loaded. The departure and
# arrival lines need a neighbour: scenes 424, 643.
# Arm that must go red: --set sha=0000000.
scene_run() {
  local r m want got
  for r in ${(ko)SER}; do
    want=$(cfg sha $(cat $(dir_of $r)/git_sha.txt))
    m=$(journal_mark $r)
    min_stop $r; sleep 1; min_start $r
    wait_jline $r ' app: app .* build ' "$m" $(cfg wait_s 30)
    got=$(print -r -- $JLINE | command grep -oE 'build g?[0-9a-f]+$' | sed 's/build g\{0,1\}//')
    if [[ -z $got ]]; then vrow k4-$r-app FAIL "nothing read" "sha=$want" "journal ' app: app … build g<sha>' after a cold start"
    elif [[ -n $want && ( $got == $want* || $want == $got* ) ]]; then vrow k4-$r-app PASS "sha=$got" "sha=$want" "journal vs About→Build"
    else vrow k4-$r-app FAIL "sha=$got" "sha=$want" "journal vs About→Build"; fi
    wait_jline $r 'history items=[0-9]+ ms=[0-9]+ ffi_ms=[0-9]+' "$m" $(cfg wait_s 30)
    judge k4-$r-history "$JSECS" le $(cfg wait_s 30) "journal: $(print -r -- ${JLINE#* * } | cut -c1-60)"
  done
}
