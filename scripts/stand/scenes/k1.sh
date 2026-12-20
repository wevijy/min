# SPDX-License-Identifier: Apache-2.0
# Self-check of hook K1 (TASK-821 step 1, check (c)): reach Settings ->
# Network by resource names alone and find `@string/net_wifi_title` there,
# whatever the app's language. The app's locale is read, not set
# (`cmd locale get-app-locales`); to try another one on an emulator:
#   adb shell cmd locale set-app-locales org.min.android --locales ru-RU
# Arm: --set ref=@string/<a name that is not on that screen> must FAIL.
scene_run() {
  local r loc title ref=$(cfg ref @string/net_wifi_title) out
  for r in ${(ko)SER}; do
    loc=$(sh_ $r cmd locale get-app-locales $PKG 2>/dev/null | sed 's/.*\[//; s/\].*//')
    open_settings $r @string/s_net >/dev/null
    out=$(ui $r has $ref --timeout 5)
    # The screen's title as matched, so the log shows which language was on screen.
    title=$(ui $r has @string/net_title | sed "s/ at .*//")
    if [[ $out == found* ]]; then vrow k1-$r PASS "$out; title $title" "найден" "app locale '${loc:-system}', Settings→Network by @string names"
    else vrow k1-$r FAIL "$out" "найден" "app locale '${loc:-system}'"; fi
    to_root $r >/dev/null
  done
}
