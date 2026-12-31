// SPDX-License-Identifier: Apache-2.0
// Root build script — plugin versions are pinned here and applied in the modules.
// Deviations from the blueprint table (documented inside, as is NDK r29):
//   AGP 9.4.1             — built-in Kotlin; its test platform brings CVE-flagged netty (floored below).
//   Kotlin 2.4.20         — AGP 9 depends on KGP 2.2.10 at runtime; declaring
//                           kotlin.android here (never applied) lifts the KGP on
//                           the classpath to match the compose compiler plugin.
plugins {
    id("com.android.application") version "9.4.1" apply false
    id("com.android.library") version "9.4.1" apply false
    id("org.jetbrains.kotlin.android") version "2.4.20" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.4.20" apply false
    id("io.github.takahirom.roborazzi") version "1.75.0" apply false
}

// Transitive dependencies — the half of the graph where CVEs live: there are 17 direct
// Maven coordinates, but several hundred get resolved. Without a lock file
// "which version we actually use" is answered only by the build, and the answer changes
// silently — the repository serves a new revision, and there is no diff.
//
// The lock pins the resolved graph in android/*/gradle.lockfile. With it the
// CVE check (OSV.dev by the coordinates from the lock file) becomes
// reproducible, and a version substitution is visible in the diff.
//
// Update after editing dependencies:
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
// Under AGP 9.4.1 no project configuration resolves netty any more (0 lock
// lines); the floor stays for whatever the connected-test run brings.
// A floor, not a pin: a newer version arriving with an AGP bump is kept rather
// than dragged back down. Raise a floor when check-maven-cve flags it.
// AGP 9.4.1's lint tool (androidLintTool) brings the rest: bouncycastle
// 1.80.2, commons-lang3 3.16.0, httpclient 4.5.6. A key is a whole group when
// the group moves in lockstep, `group:name` when it does not (org.apache.commons
// also holds commons-compress, whose versions are unrelated).
val securityFloors = mapOf(
    "io.netty" to "4.1.138.Final",
    "com.google.protobuf" to "3.25.9",
    "org.bouncycastle" to "1.86",
    "org.apache.commons:commons-lang3" to "3.20.0",
    "org.apache.httpcomponents:httpclient" to "4.5.14",
    "org.apache.httpcomponents:httpmime" to "4.5.14",
    // TASK-603 (GUAVA-CVE-2026-102554, DoS, fixed in 33.7.2): media3 brings
    // guava 33.3.1-android onto the release runtime. The flavor asked for
    // (-android, -jre) is kept; a bare request (lint's 18.0) gets the floor's.
    "com.google.guava:guava" to "33.7.2-jre",
)

/** The two builds guava ships one version in; a floor keeps the one asked for. */
val guavaFlavors = setOf("android", "jre")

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
            val floor = securityFloors["${requested.group}:${requested.name}"]
                ?: securityFloors[requested.group]
                ?: return@eachDependency
            val version = requested.version ?: return@eachDependency
            if (isBelow(version, floor)) {
                val flavor = version.substringAfter('-', "")
                val keepsFlavor = flavor in guavaFlavors && floor.substringAfter('-', "") in guavaFlavors
                useVersion(if (keepsFlavor) "${floor.substringBefore('-')}-$flavor" else floor)
                because("security floor: older versions have known vulnerabilities")
            }
        }
    }
}
