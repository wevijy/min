#!/usr/bin/env zsh
# SPDX-License-Identifier: Apache-2.0
# txctx.sh snap <serial> <peer-name> <out-file> — read the node's send counters
#   by mechanism (`tx_ctx` line of the bug-report preview) and return to the chat.
# txctx.sh send <serial> <text> — send a text from the open chat.
# TASK-387. Start and end in the open chat with <peer-name>.
set -u
cd "${0:A:h}/../.."
A=${ADB:-$HOME/Android/Sdk/platform-tools/adb}
cmd=$1; s=$2
u() { python3 scripts/stand/ui.py $s "$@"; }
case $cmd in
  snap)
    peer=$3; out=$4
    u tapdesc Back >/dev/null || { $A -s $s shell input keyevent 4; sleep 1; u tapdesc Back >/dev/null; }
    sleep 1; u tap Settings >/dev/null; sleep 1; u tap About >/dev/null; sleep 1
    u tap 'Share diagnostics' >/dev/null; sleep 2
    u dump | command grep -o "t='\(metrics\|tx_ctx\) [^']*'" > $out
    u tap Close >/dev/null; sleep 1; u tapdesc Back >/dev/null; sleep 1
    u tap Chats >/dev/null; sleep 1; u tap $peer >/dev/null; sleep 1
    cat $out
    ;;
  send)
    text=$3
    u tap Message >/dev/null; $A -s $s shell input text $text; sleep 1
    u tapdesc Send >/dev/null; sleep 1
    # SEC-15: an unverified contact asks once per send session.
    u tap Send >/dev/null 2>&1
    $A -s $s shell input keyevent 4
    ;;
esac
