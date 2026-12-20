# SPDX-License-Identifier: Apache-2.0
# Self-check of hook K2 (TASK-821 step 3): Min's Bluetooth off and on through
# the debug build's StandReceiver. Each switch must reach three places, each
# a journal line after it: the receiver (`stand: ble=…`), the service
# (`transport apply … ble=…`) and Nearby's links (`nearby links … ble=…`,
# `linksUp`, NearbyRoster.kt). Runs on an emulator: no radio is needed for
# the switch itself. Bluetooth is left on.
# Arm that must go red: --set via=startservice (the service straight from the
# shell, which refuses it: MinService is not exported).
scene_run() {
  local r m on rx item
  for r in ${(ko)SER}; do
    for on in false true; do
      m=$(journal_mark $r)
      if [[ $(cfg via broadcast) == startservice ]]; then
        sh_ $r am startservice -n $PKG/.service.MinService -a org.min.android.SET_TRANSPORT \
          --ez wifi true --ez ble $on > $(dir_of $r)/k2-startservice.txt 2>&1
      else
        sh_ $r am broadcast -a org.min.android.debug.STAND -n $PKG/.debug.StandReceiver \
          --es cmd ble --ez on $on >/dev/null
      fi
      for rx in "stand: ble=$on " "transport apply wifi=[a-z]+ ble=$on " "nearby links wifi=[a-z]+ ble=$on "; do
        item="k2-$r-ble-$on-${${rx%%:*}%% *}"
        wait_jline $r "$rx" "$m" $(cfg wait_s 20)
        judge $item "$JSECS" le $(cfg wait_s 20) "journal /$rx/ after the switch"
      done
    done
  done
}
