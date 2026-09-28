// SPDX-License-Identifier: Apache-2.0
// Root build script — версии плагинов пинятся здесь, применяются в модулях.
// Отклонения от blueprint-таблицы (задокументированы внутри, как и NDK r29):
//   AGP 8.13.2            — latest 8.x (its test platform still locks CVE-flagged netty; see TASK-178).
//   Kotlin 2.0.21         — требуется для org.jetbrains.kotlin.plugin.compose.
plugins {
    id("com.android.application") version "8.13.2" apply false
    id("com.android.library") version "8.13.2" apply false
    id("org.jetbrains.kotlin.android") version "2.0.21" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.0.21" apply false
}

// Транзитивные зависимости — та половина графа, где CVE и живут: прямых
// Maven-координат 17, а разрешается их несколько сотен. Без lock-файла
// «какая версия у нас на самом деле» отвечает только сборка, и ответ меняется
// молча — репозиторий отдаёт новую ревизию, диффа нет.
//
// Замок фиксирует разрешённый граф в android/*/gradle.lockfile. С ним
// проверка CVE (OSV.dev по координатам из lock-файла) становится
// воспроизводимой, а подмена версии — видимой в диффе.
//
// Обновление после правки зависимостей:
//   cd android && ./gradlew assembleDebug --write-locks
allprojects {
    dependencyLocking {
        lockAllConfigurations()
        lockMode.set(LockMode.STRICT)
    }
}
