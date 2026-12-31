# SPDX-License-Identifier: Apache-2.0
# TASK-644: frames of scrolling the chat list with the glass and with the
# debug probe (About -> "Glass without lens and highlight"), per phone.
# The app has no switch that turns the glass off altogether (GLASS_ENABLED is
# a compile-time constant), so "without" is the probe: blur and tint stay.
# Per arm: `dumpsys gfxinfo org.min.android reset`, scroll_s (30 s) of swipes
# on Chats, read Janky frames and the 90th percentile. Delta of janky shares
# judged against jank_delta_max (5 points, 644 AC#5 wording); "is the glass
# visible" is a person's look at the screenshot. The probe goes back as found.
# --set surface=about scrolls About instead (an emulator's one-row chat list
# draws no frames when swiped, and an empty gfxinfo is a FAIL).
# No glass is drawn on About: that arm checks the instrument, not AC#5. The phones
# were measured in a chat, whose feed runs under the glass input bar.
gfx() {  # file -> "total janky_pct p90"
  python3 - $1 <<'PY'
import re, sys
t = open(sys.argv[1], encoding="utf-8", errors="replace").read()
g = lambda p: (re.search(p, t) or [None, ""])[1]
print(g(r"Total frames rendered: (\d+)") or "", g(r"Janky frames: \d+ \(([\d.]+)%\)") or "", g(r"90th percentile: (\d+)ms") or "")
PY
}
scroll() {  # role seconds
  local r=$1 t0=$(now) w h
  # MIUI refuses `adb shell input`: with the finger in Min, Min swipes itself.
  if [[ $(ui $r via) == app ]]; then
    while (( EPOCHREALTIME - t0 < $2 )); do ui $r swipe up >/dev/null; ui $r swipe down >/dev/null; done
    return
  fi
  read w h <<< "$(sh_ $r wm size | awk -F'[ x]' '/Physical/{print $3, $4}')"
  while (( EPOCHREALTIME - t0 < $2 )); do
    sh_ $r input swipe $((w/2)) $((h*7/10)) $((w/2)) $((h*3/10)) 250
    sh_ $r input swipe $((w/2)) $((h*3/10)) $((w/2)) $((h*7/10)) 250
  done
}
scene_run() {
  local r d was arm total pct p90 ; typeset -A jank
  for r in ${(ko)SER}; do
    d=$(dir_of $r)
    open_settings $r @string/s_about >/dev/null; was=$(ui $r state @string/about_glass_probe --scroll 4)
    if [[ -z $was || $was == NO* ]]; then vrow 644-$r SKIP "no glass probe (not a debug build?)" - "About"; continue; fi
    for arm in glass probe; do
      open_settings $r @string/s_about >/dev/null
      ui $r toggle @string/about_glass_probe $([[ $arm == probe ]] && echo on || echo off) --scroll 4 >/dev/null
      if [[ $(cfg surface chats) == about ]]; then open_settings $r @string/s_about >/dev/null
      else open_tab $r @string/tab_chats >/dev/null; fi
      sleep 1
      sh_ $r dumpsys gfxinfo $PKG reset >/dev/null
      scroll $r $(cfg scroll_s 30)
      sh_ $r dumpsys gfxinfo $PKG > $d/gfx-$arm.txt
      [[ $(ui $r fg) == 1 ]] && adbs $r exec-out screencap -p > $d/644-$arm.png
      read total pct p90 <<< "$(gfx $d/gfx-$arm.txt)"
      if [[ -z $total || $total == 0 ]]; then vrow 644-$arm-$r FAIL "nothing read" "frames > 0" "gfxinfo $d/gfx-$arm.txt"
      else vrow 644-$arm-$r PERSON "janky ${pct}% p90 ${p90} ms of $total" "a person looks" "gfxinfo $d/gfx-$arm.txt"; jank[$arm]=$pct; fi
    done
    if [[ -n ${jank[glass]-} && -n ${jank[probe]-} ]]; then
      judge 644-delta-$r $(printf '%.2f' $(( ${jank[glass]} - ${jank[probe]} ))) le $(cfg jank_delta_max 5) "janky % glass − probe"
    else vrow 644-delta-$r FAIL "nothing read" "≤ $(cfg jank_delta_max 5)" "gfxinfo"; fi
    vrow 644-visible-$r PERSON "$d/644-glass.png" "is the glass visible?" "screenshot (FLAG_SECURE may black it out)"
    open_settings $r @string/s_about >/dev/null; ui $r toggle @string/about_glass_probe $was --scroll 4 >/dev/null; to_root $r >/dev/null
    unset jank; typeset -A jank
  done
}
