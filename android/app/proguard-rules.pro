# R8/ProGuard keep-rules для release. Главный риск: UniFFI/JNA резолвят
# нативные функции по ТОЧНОМУ имени класса/метода через reflection — R8
# rename/strip ⇒ краш только в release-APK на устройстве (debug не минифицир.,
# dev-loop не ловит). Правила по ПАКЕТАМ, не классам: android/min-core/.../
# uniffi/min_ffi/min_ffi.kt gitignored и регенерится — имена не пинить.

# --- UniFFI generated bindings + runtime ---
-keep class uniffi.** { *; }
-keep interface uniffi.** { *; }

# --- JNA (reflection + JNI; ссылается на java.awt, которого нет в Android) ---
-keep class com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.** { *; }
-dontwarn java.awt.**

# --- JNI native-method биндинги ---
-keepclasseswithmembernames class * {
    native <methods>;
}

# --- zxing-core (QR encode) ---
-keep class com.google.zxing.** { *; }
-dontwarn com.google.zxing.**
