plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "org.min.core"
    compileSdk = 35

    defaultConfig {
        minSdk = 26
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }

    // .so собираются scripts/build-android.sh (Phase 4a); bindings генерятся ниже.
    sourceSets["main"].jniLibs.srcDirs("src/main/jniLibs")
    sourceSets["main"].kotlin.srcDirs("src/main/kotlin")
}

dependencies {
    // UniFFI 0.31.1 Kotlin runtime; @aar — Android-вариант с нативными либами.
    implementation("net.java.dev.jna:jna:5.14.0@aar")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.8.1")
}

// Repo root = на уровень выше android/ (rootProject = android/).
val repoRoot = rootProject.projectDir.parentFile

// Пересобрать libmin_ffi.so под arm64-v8a + x86_64 (cargo-ndk).
// buildType-aware: release-сборка тянула debug-unstripped .so (~48M/abi).
// taskNames не всегда содержит весь граф — эвристика «есть Release-таск»;
// проверять по `file`/timestamp .so (см. M2.6 verify).
val buildMode =
    if (gradle.startParameter.taskNames.any { it.contains("Release") }) "release" else "debug"

// jniLibs-каталог = выход syncNativeLibs (вход generateBindings).
val jniLibsDir = file("src/main/jniLibs")

val syncNativeLibs by tasks.registering(Exec::class) {
    workingDir = repoRoot
    commandLine("bash", "scripts/build-android.sh", buildMode, "all")
    // Up-to-date: .so зависит от Rust-исходников + lock + режима сборки.
    inputs.dir(repoRoot.resolve("crates")).withPropertyName("rustSources")
    inputs.file(repoRoot.resolve("Cargo.toml")).withPropertyName("cargoToml")
    inputs.file(repoRoot.resolve("Cargo.lock")).withPropertyName("cargoLock")
    inputs.property("buildMode", buildMode)
    outputs.dir(jniLibsDir).withPropertyName("jniLibs")
}

// Сгенерировать Kotlin-bindings из .so (namespace = min_ffi по crate-имени).
val generateBindings by tasks.registering(Exec::class) {
    dependsOn(syncNativeLibs)
    workingDir = repoRoot
    commandLine(
        "cargo", "run", "-p", "min-ffi", "--features", "bindgen-cli",
        "--bin", "uniffi-bindgen", "--",
        "generate",
        "--library", "android/min-core/src/main/jniLibs/arm64-v8a/libmin_ffi.so",
        "--language", "kotlin",
        "--out-dir", "android/min-core/src/main/kotlin",
    )
    // Up-to-date: bindings зависят от arm64-.so; выход = сгенерированный пакет uniffi/.
    inputs.file(jniLibsDir.resolve("arm64-v8a/libmin_ffi.so")).withPropertyName("arm64So")
    outputs.dir(file("src/main/kotlin/uniffi")).withPropertyName("generatedBindings")
}

tasks.named("preBuild").configure {
    dependsOn(generateBindings)
}
