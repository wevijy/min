# SPDX-License-Identifier: Apache-2.0
# TASK-623 (Redmi): with the app lock on, Privacy says the screen is always
# hidden (run sheet, session 2, Redmi only).
# The caption the code shows (ui/privacy/PrivacySettingsScreen.kt:115,
# security/ScreenSecurityPolicy.kt:50): `s_scrsec_lock_sub` when the lock is
# on, the API is below 33 and "Hide the screen" is off; `s_scrsec_sub`
# otherwise. The scene reads the lock and the switch, works out which caption
# this phone must show and checks the dump for it.
# Lock off: with --set pin=<4–12 digits> the scene turns it on with that PIN
# (typed into Min's field), checks, and turns it off again with the same PIN;
# without a PIN it skips. A lock that is already on is left as it is.
enter_pin() {  # role field-ref pin
  ui $1 tap $2 --timeout 5 >/dev/null && ui $1 type $3 >/dev/null && sleep 0.5
}
lock_on() {  # role pin
  open_settings $1 @string/s_privacy >/dev/null; ui $1 tap @string/s_applock --timeout 5 >/dev/null; sleep 1.5
  ui $1 toggle @string/applock_enable on >/dev/null
  enter_pin $1 @string/applock_pin_new $2; enter_pin $1 @string/applock_pin_confirm $2
  ui $1 tap @string/applock_save --timeout 5 >/dev/null; sleep 2
  [[ $(ui $1 state @string/applock_enable) == on ]]
}
lock_off() {  # role pin
  open_settings $1 @string/s_privacy >/dev/null; ui $1 tap @string/s_applock --timeout 5 >/dev/null; sleep 1.5
  ui $1 toggle @string/applock_enable off >/dev/null
  enter_pin $1 @string/applock_pin_current $2
  ui $1 tap @string/applock_disable_confirm --timeout 5 >/dev/null; sleep 2
  [[ $(ui $1 state @string/applock_enable) == off ]]
}
scene_run() {
  local r sdk lock self want turned
  for r in ${(ko)SER}; do
    sdk=$(sdk_of $r); turned=0
    open_settings $r @string/s_privacy >/dev/null
    ui $r rowhas @string/s_applock @string/applock_state_on >/dev/null && lock=on || lock=off
    self=$(ui $r state @string/s_scrsec)
    if [[ $lock == off ]]; then
      if ! has_cfg pin; then vrow 623-$r SKIP "the lock is off; needs --set pin=…" - "Privacy"; to_root $r >/dev/null; continue; fi
      if ! lock_on $r $(cfg pin); then vrow 623-$r FAIL "the lock did not turn on" "lock on" "App lock dump"; to_root $r >/dev/null; continue; fi
      lock=on; turned=1
    fi
    want=@string/s_scrsec_sub
    [[ $lock == on && $sdk -lt 33 && $self == off ]] && want=@string/s_scrsec_lock_sub
    open_settings $r @string/s_privacy >/dev/null
    if ui $r rowhas @string/s_scrsec $want > $(dir_of $r)/623-row.txt; then
      vrow 623-$r PASS "${want#@string/}" "${want#@string/}" "Privacy row s_scrsec; lock=$lock sdk=$sdk self=$self"
    else
      ui $r row @string/s_scrsec >> $(dir_of $r)/623-row.txt
      vrow 623-$r FAIL "$(tail -n +2 $(dir_of $r)/623-row.txt | tr '\n' '/')" "${want#@string/}" "Privacy row s_scrsec; lock=$lock sdk=$sdk self=$self"
    fi
    if (( turned )); then lock_off $r $(cfg pin) || vrow 623-restore-$r FAIL "the lock did not turn off" "off" "App lock"; fi
    to_root $r >/dev/null
  done
}
