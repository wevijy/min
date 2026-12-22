# SPDX-License-Identifier: Apache-2.0
# TASK-424: seconds until a neighbour that went leaves A's Nearby, read from
# A's journal line `nearby left … link=… reason=… links=…` (hook K4), N tries
# an arm (plan §3, "Задачи до релиза"). B goes one of three ways:
#   wifi  Min's Wi-Fi off at B: A loses B's Wi-Fi link (`link=WIFI`);
#   stop  Min force-stopped at B: B leaves A's list (`links=0`);
#   ble   Min's Bluetooth off at B (hook K2): A loses B's BLE link (`link=BLE`).
# The fourth arm of the plan, B carried away by a person, stays a person's.
# Each try: B comes back, and A's journal must show `peer connected` over
# that link after it, and A's Nearby must list B over it — the live
# controls (the first alone is any neighbour: a stranger connects too, but
# only a contact is listed); a try without them FAILs and is not timed. Then the action, and the PC clock runs until A's line. The cause
# (`reason=`) and the count of `peer disconnected` in that window go with
# the number: over a minute, AC#2 asks which event did not come.
# --set peer_A=<B's name as A shows it>; arms=wifi,stop,ble; n (5); leave_max_s (60, AC#2); connect_s (120);
# settle_s (5); pre_wait_s (40). Wi-Fi and stop run on two emulators as well
# (AutoInterface); ble needs phones. B must be a contact of A: Nearby lists
# contacts only.
# Arm that must go red: --set leave_max_s=0.
CONNECTED='min_node::node: peer connected'
typeset -A LINK_RX=(wifi 'addr=Udp' stop '' ble 'addr=Ble')
typeset -A NEAR_HOW=(wifi wifi stop any ble ble)
typeset -A LEFT_RX=(wifi 'nearby left .* link=WIFI ' stop 'nearby left .* links=0' ble 'nearby left .* link=BLE ')

b_down() {  # arm
  case $1 in
    wifi) set_wifi B off >/dev/null ;;
    stop) min_stop B ;;
    ble) set_ble B off ;;
  esac
}
b_up() {  # arm
  case $1 in
    wifi) set_wifi B on >/dev/null ;;
    stop) min_start B ;;
    ble) set_ble B on ;;
  esac
}

# `peer disconnected` lines in A's journal after <ms>.
disconnects_after() {  # ms
  local f=$(dir_of A)/424-j.txt
  pull_journal A $f
  awk -v a=${1:-0} '$1>a && /peer disconnected/' $f | command grep -c .
}

try_arm() {  # arm i
  local arm=$1 i=$2 item="424-$1-$2" m s cause gone
  local T=$(cfg leave_max_s 60) C=$(cfg connect_s 120)
  m=$(journal_mark A)
  b_up $arm
  if ! wait_jline A "$CONNECTED ${LINK_RX[$arm]}" "$m" $C; then
    vrow $item FAIL "нет контроля: '$CONNECTED ${LINK_RX[$arm]}' у A за $C с" "контроль перед действием" "A journal after B came back"
    return
  fi
  if [[ -z $(near_secs A "$(cfg peer_A)" ${NEAR_HOW[$arm]} $C) ]]; then
    vrow $item FAIL "нет контроля: '$(cfg peer_A)' не в «Рядом» у A (${NEAR_HOW[$arm]}) за $C с" "контроль перед действием" "A Contacts tab after B came back"
    return
  fi
  sleep $(cfg settle_s 5)
  m=$(journal_mark A)
  b_down $arm
  # The wait goes past the threshold, so a slow departure still gets its number.
  wait_jline A "${LEFT_RX[$arm]}" "$m" $(( T + 60 ))
  s=$JSECS
  cause=$(print -r -- $JLINE | command grep -oE 'reason=[A-Z_]+ after_ms=[0-9]+ links=[0-9]+')
  gone=$(disconnects_after $m)
  judge $item "$s" le $T "A journal /${LEFT_RX[$arm]}/ from the action; ${cause:-нет строки}; peer disconnected=$gone"
  [[ -n $s ]] && TIMES[$arm]+="$s "
}

scene_run() {
  local arm i
  local -a arms=(${(s:,:)$(cfg arms wifi,stop,ble)})
  typeset -gA TIMES
  if ! attached A B; then
    for arm in $arms; do skip_rows "нужны два устройства (A и B)" 424-$arm; done
    return
  fi
  if ! has_cfg peer_A; then
    for arm in $arms; do skip_rows "нужен --set peer_A=…" 424-$arm; done
    return
  fi
  local was_b=$(wifi_state B)
  for arm in $arms; do
    if [[ $arm == ble ]] && ! ble_ready A B; then skip_rows "нужен телефон (BLE)" 424-ble; continue; fi
    # B starts the arm gone, so the first try's return is a new connection:
    # wait for A's departure line (or pre_wait_s, if B was not listed).
    local m0=$(journal_mark A)
    b_down $arm
    wait_jline A "${LEFT_RX[$arm]}" "$m0" $(cfg pre_wait_s 40)
    for i in {1..$(cfg n 5)}; do try_arm $arm $i; done
    b_up $arm
    vrow 424-$arm PERSON "секунды: ${TIMES[$arm]:-нет}" "N=$(cfg n 5), медиана — человеку" "PC clock to A's journal line"
  done
  min_start B; sleep 2
  [[ -n $was_b ]] && set_wifi B $was_b >/dev/null
  ble_ready B && set_ble B on
}
