# R8/ProGuard keep rules for release. The main risk: UniFFI/JNA resolve
# native functions by the EXACT class/method name via reflection — an R8
# rename/strip ⇒ a crash only in the release APK on a device (debug is not minified,
# the dev loop does not catch it). Rules by PACKAGE, not by class: android/min-core/.../
# uniffi/min_ffi/min_ffi.kt is gitignored and regenerated — do not pin names.

# --- UniFFI generated bindings + runtime ---
-keep class uniffi.** { *; }
-keep interface uniffi.** { *; }

# --- JNA (reflection + JNI; references java.awt, which Android lacks) ---
-keep class com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.** { *; }
-dontwarn java.awt.**

# --- JNI native-method bindings ---
-keepclasseswithmembernames class * {
    native <methods>;
}

# --- zxing-core (QR encode) ---
-keep class com.google.zxing.** { *; }
-dontwarn com.google.zxing.**
