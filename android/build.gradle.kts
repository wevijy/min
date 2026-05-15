// Root build script — версии плагинов пинятся здесь, применяются в модулях.
// Отклонения от blueprint-таблицы (документировано в CONTINUITY, как NDK r29):
//   AGP 8.7.2 (не 8.5.0)  — официальная поддержка compileSdk 35 без suppress-флага.
//   Kotlin 2.0.21         — требуется для org.jetbrains.kotlin.plugin.compose.
plugins {
    id("com.android.application") version "8.7.2" apply false
    id("com.android.library") version "8.7.2" apply false
    id("org.jetbrains.kotlin.android") version "2.0.21" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.0.21" apply false
}
