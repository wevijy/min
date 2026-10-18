#!/bin/zsh
# SPDX-License-Identifier: Apache-2.0
# Cut a phone screencast into the frames where the screen changed, for review.
#
# usage: frames.sh <video> [out-dir] [threshold]
# Writes <out-dir> (default: <video>-frames/): f0001.png… scaled to 720 px
# height, and index.txt — one line per frame with its time in the video, plus
# the recording's creation_time when the container carries it, to match the
# frames against the diag report (TASK-367) by wall clock.
# threshold: scene-change score 0..1 (default 0.004); lower keeps more frames.
# 0.004 keeps a low-contrast message bubble (score 0.0055) and stays above
# mid-fling list scrolling (max 0.0036). A change that fades in slower than
# one sample (0.1 s) scores below it and shows up by the next 5 s tick.
# A frame is also kept every 5 s of a still screen, so a hang stays visible.
# Scored at 10 fps in RGB: Android recorders emit no frames on a still screen
# (fps fills them in), and luma alone misses a change of hue.
V=$1; O=${2:-$1-frames}; T=${3:-0.004}
[[ -f $V ]] || { echo "ERR: no video: $V"; exit 1 }
mkdir -p $O; rm -f $O/f<->.png(N)  # a rerun must not leave stale frames
ffprobe -v error -show_entries format=duration:format_tags=creation_time \
  -of default=nw=1 $V > $O/index.txt
ffmpeg -hide_banner -loglevel info -i $V \
  -vf "fps=10:eof_action=pass,scale=-2:720,format=rgb24,select='eq(n\,0)+gt(scene\,$T)+gte(t-prev_selected_t\,5)',showinfo" \
  -fps_mode vfr $O/f%04d.png 2> $O/ffmpeg.log || { echo "ERR: ffmpeg failed, see $O/ffmpeg.log"; exit 1 }
command grep -oE 'n: *[0-9]+ .*pts_time:[0-9.]+' $O/ffmpeg.log \
  | sed -E 's/n: *([0-9]+) .*pts_time:([0-9.]+)/\1 \2/' \
  | awk '{ printf "f%04d.png t=%.1fs\n", $1 + 1, $2 }' >> $O/index.txt
echo "frames=$(ls $O | command grep -c '^f[0-9]*\.png$') out=$O"
