// SPDX-License-Identifier: Apache-2.0
// Root build script — версии плагинов пинятся здесь, применяются в модулях.
// Отклонения от blueprint-таблицы (задокументированы внутри, как и NDK r29):
//   AGP 8.13.2            — latest 8.x (its test platform brings CVE-flagged netty; floored below).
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
//
// --write-locks never drops entries of configurations that stopped resolving,
// and the dependency reports alone miss androidApis. A clean re-lock: empty
// both gradle.lockfile, then
//   ./gradlew :app:dependencies :min-core:dependencies \
//             assembleDebug testDebugUnitTest lintDebug --write-locks

// Security floors for transitive artifacts we never ask for directly. AGP's
// unified test platform (_internal-unified-test-platform-*) brings netty and
// protobuf with known advisories; those configurations extend nothing of ours,
// so dependency constraints cannot reach them, and resolutionStrategy can.
// A floor, not a pin: a newer version arriving with an AGP bump is kept rather
// than dragged back down (TASK-178). Raise a floor when check-maven-cve flags it.
val securityFloors = mapOf(
    "io.netty" to "4.1.138.Final",
    "com.google.protobuf" to "3.25.9",
)

fun versionParts(version: String): List<Int> =
    version.split('.', '-').map { it.toIntOrNull() ?: 0 }

fun isBelow(version: String, floor: String): Boolean {
    val have = versionParts(version)
    val need = versionParts(floor)
    for (i in 0 until maxOf(have.size, need.size)) {
        val diff = have.getOrElse(i) { 0 } - need.getOrElse(i) { 0 }
        if (diff != 0) return diff < 0
    }
    return false
}

allprojects {
    dependencyLocking {
        lockAllConfigurations()
        lockMode.set(LockMode.STRICT)
    }
    configurations.configureEach {
        resolutionStrategy.eachDependency {
            val floor = securityFloors[requested.group] ?: return@eachDependency
            val version = requested.version ?: return@eachDependency
            if (isBelow(version, floor)) {
                useVersion(floor)
                because("security floor, see TASK-178")
            }
        }
    }
}
