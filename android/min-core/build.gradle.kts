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

    // .so собираются scripts/build-android.sh (Phase 4a); bindings генерятся ниже.
    // Both land in AGP's default source dirs (src/main/jniLibs, src/main/kotlin);
    // AGP 9 cannot resolve the old `sourceSets["main"]` accessor here.
}

dependencies {
    // UniFFI 0.32.2 Kotlin runtime; @aar — Android-вариант с нативными либами.
    implementation("net.java.dev.jna:jna:5.19.1@aar")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.11.0")
    // `LINT-UNIFFI-CLEANER`: Android-вариант UniffiCleaner (см.
    // crates/min-ffi/uniffi.toml) генерится с `@RequiresApi`, а модуль тянул
    // только JNA + korutiny. Версия совпадает с той, что уже приезжала сюда
    // транзитивно, — новый артефакт не заводим.
    implementation("androidx.annotation:annotation:1.11.0")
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

// ANDROID-RELEASE-BUILD-FFI-BINDGEN-STRIPPED-SO: release .so собирается с
// `strip = "symbols"` (Cargo.toml, намеренно для PROD-FFI-PANIC) — uniffi-bindgen
// в library-mode молча (exit 0, без единой строки вывода) не находит в нём
// метаданные и генерирует 0 файлов. FFI API-поверхность от профиля не зависит,
// поэтому для генерации `.kt` всегда собираем ОТДЕЛЬНЫЙ debug .so (только
// arm64-v8a — bindgen не смотрит на ABI), не трогая тот, что реально пакуется в
// APK. В debug-сборке jniLibs/ уже содержит debug .so — этот таск там не нужен
// и не запускается (`onlyIf`).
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

// Сгенерировать Kotlin-bindings из .so (namespace = min_ffi по crate-имени).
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
    // Up-to-date: bindings зависят от .so, использованного ДЛЯ ГЕНЕРАЦИИ (debug
    // в release-сборке, см. выше) И от конфига генератора; выход = сгенерированный
    // пакет uniffi/. Без второго входа правка `uniffi.toml` молча не применялась
    // бы на инкрементальной сборке: таск оставался бы UP-TO-DATE, а `.kt` —
    // прежним, то есть «починено» было бы неотличимо от «не пересобралось».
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
