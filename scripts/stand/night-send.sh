#!/usr/bin/env zsh
# SPDX-License-Identifier: Apache-2.0
# Night sender for scene night-start (TASK-821): count messages, one every
# every_s seconds, each `night-<id>-<n>`; one line per send in sent.tsv:
# n, PC time (unix s), exit code of `min send`.
# usage: night-send.sh <out-dir> <min-bin> <identity> <server> <to> <id> <count> <every_s>
OUT=$1 MIN=$2 ID=$3 SRV=$4 TO=$5 RUN=$6 N=$7 EVERY=$8
for i in $(seq 1 $N); do
  t=$(date +%s)
  $MIN send --identity $ID --server $SRV --to $TO --text "night-$RUN-$i" --timeout 120 >> $OUT/night-send-$i.log 2>&1
  print -r -- "$i	$t	$?" >> $OUT/sent.tsv
  (( i < N )) && sleep $EVERY
done
