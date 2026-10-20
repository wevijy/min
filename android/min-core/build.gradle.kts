// SPDX-License-Identifier: Apache-2.0
plugins {
    id("com.android.library")
}

android {
    namespace = "org.min.core"
    compileSdk = 35

    defaultConfig {
        minSdk = 29
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    // .so are built by scripts/build-android.sh (Phase 4a); bindings are generated below.
    // Both land in AGP's default source dirs (src/main/jniLibs, src/main/kotlin);
    // AGP 9 cannot resolve the old `sourceSets["main"]` accessor here.
}

dependencies {
    // UniFFI 0.32.2 Kotlin runtime; @aar is the Android variant with native libraries.
    implementation("net.java.dev.jna:jna:5.19.1@aar")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.11.0")
    // `LINT-UNIFFI-CLEANER`: the Android variant of UniffiCleaner (see
    // crates/min-ffi/uniffi.toml) is generated with `@RequiresApi`, and the module pulled in
    // only JNA + coroutines. The version matches the one already arriving here
    // transitively — we do not add a new artifact.
    implementation("androidx.annotation:annotation:1.11.0")
}

// Repo root = one level above android/ (rootProject = android/).
val repoRoot = rootProject.projectDir.parentFile

// Rebuild libmin_ffi.so for arm64-v8a + x86_64 (cargo-ndk).
// buildType-aware: the release build pulled in the debug unstripped .so (~48M/ABI).
// taskNames does not always contain the whole graph — a heuristic "there is a Release task";
// check by `file`/timestamp of the .so (see M2.6 verify).
val buildMode =
    if (gradle.startParameter.taskNames.any { it.contains("Release") }) "release" else "debug"

// jniLibs directory = output of syncNativeLibs (input of generateBindings).
val jniLibsDir = file("src/main/jniLibs")

val syncNativeLibs by tasks.registering(Exec::class) {
    workingDir = repoRoot
    commandLine("bash", "scripts/build-android.sh", buildMode, "all")
    // Up-to-date: the .so depends on the Rust sources + lock + build mode.
    inputs.dir(repoRoot.resolve("crates")).withPropertyName("rustSources")
    inputs.file(repoRoot.resolve("Cargo.toml")).withPropertyName("cargoToml")
    inputs.file(repoRoot.resolve("Cargo.lock")).withPropertyName("cargoLock")
    inputs.file(repoRoot.resolve("scripts/build-android.sh")).withPropertyName("buildScript")
    inputs.property("buildMode", buildMode)
    outputs.dir(jniLibsDir).withPropertyName("jniLibs")
}

// ANDROID-RELEASE-BUILD-FFI-BINDGEN-STRIPPED-SO: the release .so is built with
// `strip = "symbols"` (Cargo.toml, deliberately, for PROD-FFI-PANIC) — uniffi-bindgen
// in library mode silently (exit 0, without a single line of output) does not find
// metadata in it and generates 0 files. The FFI API surface does not depend on the profile,
// so to generate `.kt` we always build a SEPARATE debug .so (arm64-v8a only —
// bindgen does not look at the ABI), without touching the one that is actually packed into the
// APK. In a debug build jniLibs/ already contains the debug .so — this task is not needed there
// and does not run (`onlyIf`).
val bindgenSoDir = layout.buildDirectory.dir("bindgenSo").get().asFile
val bindgenSoFile = bindgenSoDir.resolve("arm64-v8a/libmin_ffi.so")

val syncNativeLibsForBindgen by tasks.registering(Exec::class) {
    onlyIf { buildMode == "release" }
    workingDir = repoRoot
    commandLine("bash", "scripts/build-android.sh", "debug", "arm64", bindgenSoDir.absolutePath)
    inputs.dir(repoRoot.resolve("crates")).withPropertyName("rustSources")
    inputs.file(repoRoot.resolve("Cargo.toml")).withPropertyName("cargoToml")
    inputs.file(repoRoot.resolve("Cargo.lock")).withPropertyName("cargoLock")
    outputs.dir(bindgenSoDir).withPropertyName("bindgenSo")
}

// Generate Kotlin bindings from the .so (namespace = min_ffi from the crate name).
val generateBindings by tasks.registering(Exec::class) {
    dependsOn(syncNativeLibs, syncNativeLibsForBindgen)
    workingDir = repoRoot
    val bindgenLibrary =
        if (buildMode == "release") bindgenSoFile else jniLibsDir.resolve("arm64-v8a/libmin_ffi.so")
    commandLine(
        "cargo", "run", "-p", "min-ffi", "--features", "bindgen-cli",
        "--bin", "uniffi-bindgen", "--",
        "generate",
        "--library", bindgenLibrary.relativeTo(repoRoot).path,
        "--language", "kotlin",
        "--out-dir", "android/min-core/src/main/kotlin",
    )
    // Up-to-date: the bindings depend on the .so used FOR GENERATION (debug
    // in a release build, see above) AND on the generator config; the output is the generated
    // uniffi/ package. Without a second input, an edit of `uniffi.toml` would silently not apply
    // on an incremental build: the task would stay UP-TO-DATE and the `.kt` would stay the
    // same, so "fixed" would be indistinguishable from "not rebuilt".
    inputs.file(bindgenLibrary).withPropertyName("bindgenLibrary")
    inputs.file(repoRoot.resolve("crates/min-ffi/uniffi.toml")).withPropertyName("uniffiConfig")
    outputs.dir(file("src/main/kotlin/uniffi")).withPropertyName("generatedBindings")
}

tasks.named("preBuild").configure {
    dependsOn(generateBindings)
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}
