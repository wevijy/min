#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Min Android dev-loop helper (Phase 4e).
#
#   ./scripts/min-android-devloop.sh build            — debug APK
#   ./scripts/min-android-devloop.sh install           — APK → подключённое устройство + adb reverse
#   ./scripts/min-android-devloop.sh host <identity>   — поднять локальный узел (TCP :4242) как peer
#   ./scripts/min-android-devloop.sh ip                — показать LAN-IP (для device↔device / phone↔laptop)
#   ./scripts/min-android-devloop.sh emulator          — поднять x86_64-AVD min_test (Стенд А, без железа)
#
# Стенд А (ПК + эмулятор, полностью автономно — без телефона): `emulator` поднимает
# x86_64-AVD, затем `install` (debug APK мульти-ABI вкл. x86_64) + `host`. Эмулятор
# НЕ покрывает радио/камеру/биометрию — для них вариант B (телефон по USB).
# Gotcha: глобально ANDROID_HOME=/opt/android-sdk (без образа android-35); образ и
# AVD — в ~/Android/Sdk, поэтому ниже ЯВНО переопределяем env + передаём -sysdir,
# иначе FATAL "Broken AVD system path".
#
# КАНОНИЧЕСКИЙ dev-loop для 4e — вариант B (телефон + ноут-узел).
# Чистый device↔device same-Wi-Fi (blueprint §4e) пока НЕ поддержан UI:
# NetSettings умеет только client-connect, кнопки start_listen нет (отложено
# в P5/4f). Для device↔device можно вручную поднять listen на одном устройстве:
#   adb shell am startservice -n org.min.android/.service.MinService \
#       -a org.min.android.START_LISTEN
# но штатный путь тестирования 4e — вариант B ниже.
#
#   B. Телефон + ноут (канонический dev-loop 4e):
#      1) ноут:  ./scripts/min-android-devloop.sh host alice
#      2) телефон по USB:  ./scripts/min-android-devloop.sh install
#         (выставит adb reverse tcp:4242 → ноут:4242)
#      3) в приложении: Настройки → Сеть → 127.0.0.1:4242 → Подключиться
#      4) Поблизости → появится «alice» → Add → чат → отправить сообщение
#      5) в логе ноута увидите входящее `[lxmf ...]`
#      6) ответ с ноута:  ./target/debug/min send --identity alice \
#             --to <phone_destination_hex> "привет обратно"
#         (phone hex виден в приложении: Настройки→Аккаунт)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APK="$ROOT/android/app/build/outputs/apk/debug/app-debug.apk"
ADB="${ANDROID_HOME:-$HOME/Android/Sdk}/platform-tools/adb"
[ -x "$ADB" ] || ADB=adb

case "${1:-}" in
  build)
    cd "$ROOT/android"
    JAVA_HOME="${JAVA_HOME:-/opt/android-studio/jbr}" ./gradlew --no-daemon :app:assembleDebug
    echo "APK: $APK"
    ;;
  install)
    [ -f "$APK" ] || { echo "нет APK — сначала: $0 build"; exit 1; }
    "$ADB" install -r -t "$APK"
    "$ADB" reverse tcp:4242 tcp:4242 && echo "adb reverse tcp:4242 → host:4242 OK"
    ;;
  host)
    ID="${2:-alice}"
    [ -f "$HOME/.config/min/$ID.identity" ] || \
      "$ROOT/target/debug/min" identity-create --name "$ID"
    echo ">>> узел '$ID' слушает 0.0.0.0:4242 (Ctrl-C для остановки)"
    RUST_LOG=info "$ROOT/target/debug/min" run --identity "$ID" --listen 0.0.0.0:4242 --seconds 0
    ;;
  ip)
    ip -4 addr show scope global 2>/dev/null | awk '/inet /{print $2}' | cut -d/ -f1
    ;;
  emulator)
    SDK="${ANDROID_HOME_LOCAL:-$HOME/Android/Sdk}"
    export ANDROID_HOME="$SDK" ANDROID_SDK_ROOT="$SDK"
    export ANDROID_AVD_HOME="${ANDROID_AVD_HOME:-$HOME/.config/.android/avd}"
    AVD="${AVD:-min_test}"
    SYSDIR="$SDK/system-images/android-35/default/x86_64/"
    echo ">>> boot AVD '$AVD' (фоном, ~20-40s); затем: $0 install && $0 host alice"
    "$SDK/emulator/emulator" -avd "$AVD" -sysdir "$SYSDIR" \
      -no-snapshot-load -no-audio -no-boot-anim -gpu swiftshader_indirect >/tmp/min-emu.log 2>&1 &
    "$ADB" wait-for-device
    until [ "$("$ADB" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ]; do sleep 2; done
    echo ">>> эмулятор готов (boot_completed=1)"
    ;;
  *)
    sed -n '2,30p' "$0"
    ;;
esac
