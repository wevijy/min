#!/bin/zsh
# SPDX-License-Identifier: Apache-2.0
# One device snapshot of the Min app for stand measurements (TASK-342, TASK-368).
#
# usage: snap.sh <serial> <label> <out-dir>
# Writes <out-dir>/snap-<serial>-<label>/: process stat/status, meminfo,
# power history (notification posts), netstats (per-uid bytes), wlan0 snmp6,
# /proc/net/dev, app storage, diag journal bytes (TASK-367). Compare two labels with delta.py.
A=${ADB:-$HOME/Android/Sdk/platform-tools/adb}
S=$1; L=$2; O=$3/snap-$S-$L; mkdir -p $O
P=$($A -s $S shell pidof org.min.android | tr -d '\r')
# `userId=` on older images, `appId=` on android-35
UID_=$($A -s $S shell dumpsys package org.min.android | command grep -m1 -E "(userId|appId)=" | sed -E 's/.*(userId|appId)=([0-9]+).*/\2/' | tr -d '\r')
echo "pid=$P uid=$UID_ date=$($A -s $S shell date +%s)" > $O/meta.txt
$A -s $S shell cat /proc/$P/stat > $O/stat.txt
$A -s $S shell cat /proc/$P/status > $O/status.txt
$A -s $S shell ls /proc/$P/task | wc -l > $O/threads.txt
$A -s $S shell dumpsys meminfo org.min.android > $O/meminfo.txt
$A -s $S shell dumpsys power > $O/power.txt
$A -s $S shell dumpsys netstats detail > $O/netstats.txt
$A -s $S shell cat /proc/net/dev_snmp6/wlan0 > $O/snmp6.txt
$A -s $S shell cat /proc/net/dev > $O/netdev.txt
$A -s $S shell run-as org.min.android du -a -k . > $O/du.txt 2>&1
$A -s $S shell 'run-as org.min.android stat -c "%s %n" files/logs/diag.log files/logs/diag.1.log' > $O/journal.txt 2>&1
echo done $O
