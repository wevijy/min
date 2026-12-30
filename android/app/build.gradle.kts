// SPDX-License-Identifier: Apache-2.0
import java.io.FileInputStream
import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
    id("io.github.takahirom.roborazzi")
}

// Release signing: credentials come from the gitignored keystore.properties (provisioned by the
// build host / user — we do NOT generate a prod key one-sidedly).
//
// RELEASE-APK-DEBUG-SIGNED: no file → release is signed with the debug key,
// whose private part every Android SDK developer has. Such an APK
// must not be handed out: anyone can build an "update" that the system would accept.
// Not everybody who builds has the key, so we do not forbid the build, but **mark the
// artifact so that there is nothing to mistake it for a release one** — see the
// `release {}` block below.
//
// The key is `base` of scripts/apk-keys.sh, and `apk-keys.sh sign` adds the post-quantum
// pair after `assembleRelease`. Leave the passwords out of the file to give them in
// APK_KEYS_PASS instead of keeping them on the disk.
val keystorePropsFile = rootProject.file("keystore.properties")
val keystoreProps = Properties().apply {
    if (keystorePropsFile.exists()) FileInputStream(keystorePropsFile).use { load(it) }
}

// VERSION-DRIFT: the only source of the product version is `[workspace.package]
// version` in the root Cargo.toml. The same trick as `rustAddressLen` below, and for the
// same reason: while the number sat here as a literal, Android went to 0.0.14, Cargo
// stayed at 0.0.1, and at one point the version went backwards (0.4.0 → 0.0.7).
//
// Version not found ⇒ we fail at configuration, rather than build an APK from a silently
// outdated literal.
val cargoVersion: String = run {
    val src = rootProject.projectDir.parentFile.resolve("Cargo.toml")
    // The closing quote is written as a character class ["], not as a literal: a raw string
    // ending in a quote gives """" — valid, but it reads like a typo.
    Regex("""^version\s*=\s*["](\d+)\.(\d+)\.(\d+)["]""", RegexOption.MULTILINE)
        .find(src.readText())
        ?.let { "${it.groupValues[1]}.${it.groupValues[2]}.${it.groupValues[3]}" }
        ?: throw GradleException(
            "VERSION-DRIFT: version not found in ${src.path}. " +
                "The [workspace.package] section was renamed or moved — fix " +
                "this parser, otherwise the APK version will silently drift from Rust again.",
        )
}

// versionCode grows monotonically with semver (Play rejects duplicates) and is stable
// across branches — unlike a build counter. The scheme is
// major*10000 + minor*100 + patch: for 0.0.15 it gives 15, one above
// the 14 already installed on devices. The minor/patch digits are 100 each — the ceiling of
// the scheme, it does not count past 99; when approaching it, change the scheme rather than
// silently overflow.
val appVersionCode = (project.findProperty("versionCode") as String?)?.toIntOrNull()
    ?: cargoVersion.split(".").map(String::toInt).let { (maj, min, pat) ->
        require(min < 100 && pat < 100) {
            "VERSION-DRIFT: minor/patch ≥ 100 do not fit the versionCode scheme " +
                "(major*10000 + minor*100 + patch), version $cargoVersion"
        }
        maj * 10000 + min * 100 + pat
    }

// versionName = plain semver. The phase codename ("-groupwire") was removed: under SemVer
// a suffix after a hyphen means a PRE-release, which sorts BELOW the same version without
// it — the opposite of what was intended. The role of "telling which build is on the phone"
// is already played by BuildConfig.GIT_SHA below.
val appVersionName = (project.findProperty("versionName") as String?) ?: cargoVersion

// Short git SHA in BuildConfig: it lets the UI tell the installed build apart (a stale
// sideload is indistinguishable by the static versionCode). It is computed at the
// configure stage, with a safe fallback "unknown" (no git / detached / error).
val gitSha: String = try {
    providers.exec { commandLine("git", "rev-parse", "--short", "HEAD") }
        .standardOutput.asText.get().trim()
} catch (e: Exception) {
    "unknown"
}

// WIDTH-DRIFT S2 (FFI-CONST-SYNC): the width of the protocol address has a single
// source in Rust (`min-identity::ADDRESS_LEN`). The Kotlin compiler does not look across
// the boundary, so the value is pulled out here, at the configure stage, and it
// flows into BuildConfig; `AddressWidth` (the only Kotlin point of width) reads it
// from there. This way production code cannot fall behind Rust with a literal — exactly
// what five sites got stuck on at 16 bytes after the address was widened to 24.
//
// Constant not found ⇒ we fail at configuration, rather than build an APK from a silently
// outdated value: a silently wrong width is worse than a red build.
val rustAddressLen: Int = run {
    val src = rootProject.projectDir.parentFile.resolve("crates/min-identity/src/lib.rs")
    val match = Regex("""pub\s+const\s+ADDRESS_LEN\s*:\s*usize\s*=\s*(\d+)\s*;""")
        .find(src.readText())
        ?: throw GradleException(
            "WIDTH-DRIFT: ADDRESS_LEN not found in ${src.path}. " +
                "The constant was renamed or moved — fix this parser, " +
                "otherwise the Kotlin side will silently drift from Rust again.",
        )
    match.groupValues[1].toInt()
}

// KOTLIN-RUST-CONST-DUPLICATES-UNGUARDED: the group role byte. `GroupRole.toU8()`
// (`GroupStore.kt`) is a second copy of `Role::to_u8` (`crates/min-node/src/roles.rs`),
// and it travels over FFI in `changeGroupRole`/`GroupRolesSnapshot`. A divergence would show
// up not as a refusal but as a SILENT demotion of rights: `GroupRole.fromU8`
// fail-safes an unknown byte into `Member`.
//
// The same trick as `rustAddressLen`: we extract the correspondence from the Rust source at
// the configure stage and check it with a test. If not found — we fail at configuration,
// rather than build an APK from a silently outdated copy.
val rustRoleWireBytes: String = run {
    val src = rootProject.projectDir.parentFile.resolve("crates/min-node/src/roles.rs")
    val text = src.readText()
    val body = Regex(
        """pub\s+fn\s+to_u8\s*\(\s*self\s*\)\s*->\s*u8\s*\{(.*?)\n    \}""",
        RegexOption.DOT_MATCHES_ALL,
    ).find(text)?.groupValues?.get(1)
        ?: throw GradleException(
            "ROLE-DRIFT: `Role::to_u8` not found in ${src.path}. The function " +
                "was renamed or moved — fix this parser, otherwise the role byte " +
                "will silently drift from Rust again.",
        )
    val pairs = Regex("""Role::(\w+)\s*=>\s*(\d+)""").findAll(body)
        .map { "${it.groupValues[1]}=${it.groupValues[2]}" }
        .toList()
    if (pairs.isEmpty()) {
        throw GradleException("ROLE-DRIFT: the body of `Role::to_u8` yielded no match branches (${src.path})")
    }
    pairs.joinToString(",")
}

// The ABIs the core is built for (`scripts/build-android.sh`). Dependencies
// ship more, and a phone picks its folder without looking inside: a 32-bit one
// would install an app with no core in it. Guard: `scripts/check-apk-abis.py`.
val coreAbis = listOf("arm64-v8a", "x86_64")

// A release is one APK per ABI, so that a phone does not download the
// emulator's half. A debug build stays the single `app-debug.apk` that the gate
// and the device scripts take. AGP has no per-build-type switch for splits,
// hence the task names, as in `min-core/build.gradle.kts`.
val splitByAbi = gradle.startParameter.taskNames.any { it.contains("Release") }

android {
    namespace = "org.min.android"
    // Compose BOM 2026.09 and navigation 2.10 refuse to compile against less
    // than API 37. compileSdk only widens the API surface we may call;
    // targetSdk (runtime behaviour) stays put.
    compileSdk = 37

    defaultConfig {
        applicationId = "org.min.android"
        minSdk = 29
        targetSdk = 35
        versionCode = appVersionCode
        versionName = appVersionName
        buildConfigField("String", "GIT_SHA", "\"$gitSha\"")
        // WIDTH-DRIFT S2: see `rustAddressLen` above. Read it through
        // `AddressWidth`, not directly.
        buildConfigField("int", "RUST_ADDRESS_LEN", "$rustAddressLen")
        // KOTLIN-RUST-CONST-DUPLICATES-UNGUARDED: see `rustRoleWireBytes` above.
        // Format — `Owner=0,Admin=1,Member=2`; checked by `GroupRoleWireTest`.
        buildConfigField("String", "RUST_ROLE_WIRE_BYTES", "\"$rustRoleWireBytes\"")
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // AGP refuses the filter next to ABI splits; there the splits do its job.
        if (!splitByAbi) {
            ndk { abiFilters += coreAbis }
        }
    }

    splits {
        abi {
            isEnable = splitByAbi
            reset()
            include(*coreAbis.toTypedArray())
            isUniversalApk = false
        }
    }

    signingConfigs {
        create("release") {
            if (keystorePropsFile.exists()) {
                storeFile = file(keystoreProps.getProperty("storeFile"))
                val asked = providers.environmentVariable("APK_KEYS_PASS").orNull
                storePassword = keystoreProps.getProperty("storePassword") ?: asked
                keyAlias = keystoreProps.getProperty("keyAlias")
                keyPassword = keystoreProps.getProperty("keyPassword") ?: asked
            }
        }
    }

    buildTypes {
        debug {
            isMinifyEnabled = false
        }
        release {
            isMinifyEnabled = true
            // shrinkResources will be enabled after minify+R8 are green on the
            // device (advisor: minify-only first, then shrink).
            isShrinkResources = false
            isDebuggable = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            // RELEASE-APK-DEBUG-SIGNED. The silent fallback to debug signing was replaced
            // by a marked one: the suffix goes into both applicationId and
            // versionName, so such an APK (a) does not install as an update over the real
            // `org.min.android`, (b) is visible as debug-signed on the "About" screen and
            // in `adb shell pm list packages`.
            // It is removed by the appearance of `keystore.properties`, not by editing this
            // file. To override it in a CI-like run: `-PallowDebugSignedRelease` is deliberately
            // not provided — there must be no bypass.
            if (keystorePropsFile.exists()) {
                signingConfig = signingConfigs.getByName("release")
            } else {
                signingConfig = signingConfigs.getByName("debug")
                applicationIdSuffix = ".debugsigned"
                versionNameSuffix = "-DEBUGSIGNED-DO-NOT-DISTRIBUTE"
                project.logger.warn(
                    "RELEASE-APK-DEBUG-SIGNED: keystore.properties not found " +
                        "(${keystorePropsFile.path}) — release APK is signed with the " +
                        "DEBUG key. The artifact is marked " +
                        "applicationId=.debugsigned / versionName=-DEBUGSIGNED-" +
                        "DO-NOT-DISTRIBUTE. Do not hand it out to people.",
                )
            }
        }
    }

    // Lists the app's languages for the Android 13+ per-app language picker
    // (Settings → Apps → Min → Language); the default locale is named in
    // `src/main/res/resources.properties`.
    androidResources {
        generateLocaleConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures {
        compose = true
        // AGP 8 requires an explicit flag to generate BuildConfig (VERSION_NAME/
        // VERSION_CODE/GIT_SHA — we show the build version on the "About" screen).
        buildConfig = true
    }
    // MOBILE-UI-SKILL: Roborazzi renders every @Preview on the JVM (Robolectric);
    // generated tests need merged resources to resolve strings and themes.
    testOptions {
        unitTests {
            isIncludeAndroidResources = true
            all {
                it.systemProperties["robolectric.pixelCopyRenderMode"] = "hardware"
                // TASK-690: the whole suite runs in one test JVM and its heap grows
                // class by class; at Gradle's default 512 MiB it ran out late in the
                // alphabet (ui.rosters) once the onboarding screenshots and tests
                // were added, and the base commit passed with no room to spare.
                it.maxHeapSize = "1g"
                // TASK-458: `IntroCarrierVectorsTest` reads the Rust side's corpus;
                // without the input a corpus change leaves the test UP-TO-DATE.
                it.inputs.file(
                    rootProject.projectDir.parentFile.resolve("crates/min-node/src/intro_carrier/vectors.txt"),
                ).withPropertyName("introCarrierVectors")
                // TASK-459: `BleHandshakeVectorsTest` reads the desktop radio's corpus.
                it.inputs.file(
                    rootProject.projectDir.parentFile.resolve("crates/min-transport/src/ble/handshake_vectors.txt"),
                ).withPropertyName("bleHandshakeVectors")
            }
        }
    }
}

// The release APK is downloaded and passed from phone to phone, so its size
// matters more than the copy of the libraries Android then unpacks on install
// (decision 2026-12-30).
androidComponents {
    onVariants(selector().withBuildType("release")) { variant ->
        variant.packaging.jniLibs.useLegacyPackaging.set(true)
    }
}

// MOBILE-UI-SKILL: one screenshot test per @Preview under org.min.android.ui —
// the agent's eyes for UI changes (`scripts/ui-snapshot.sh`), not a gate.
roborazzi {
    @OptIn(com.github.takahirom.roborazzi.ExperimentalRoborazziApi::class)
    generateComposePreviewRobolectricTests {
        enable = true
        packages = listOf("org.min.android.ui")
        includePrivatePreviews = true
    }
}

dependencies {
    implementation(project(":min-core"))

    implementation(platform("androidx.compose:compose-bom:2026.09.00"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    // @Preview annotations only (MOBILE-UI-SKILL); no tooling runtime in the APK.
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.core:core-ktx:1.19.1")
    implementation("androidx.navigation:navigation-compose:2.10.2")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.11.0")
    // MSGR-APPLOCK A4: ProcessLifecycleOwner (relock ONLY when the whole process goes to
    // the background — not on a picker/scanner external Activity; otherwise every attach
    // would break, advisor) + BiometricPrompt (requires a FragmentActivity; it pulls in
    // androidx.fragment transitively).
    implementation("androidx.lifecycle:lifecycle-process:2.11.0")
    implementation("androidx.biometric:biometric:1.1.0")
    // biometric:1.1.0 pulls in fragment:1.2.5 (the old one breaks
    // registerForActivityResult lint/runtime). We explicitly raise it to a version
    // aligned with activity-compose 1.13.x / lifecycle 2.11.x.
    implementation("androidx.fragment:fragment:1.9.1")
    implementation("com.google.zxing:core:3.5.4") // QR encode (no camera)
    implementation("com.journeyapps:zxing-android-embedded:4.3.0") // QR scan (UX-C)
    implementation("com.jakewharton.timber:timber:5.0.1") // structured logging
    // TASK-335: video playback (decision 2026-10-14: these two only — no
    // material3, HLS, DASH, Cast or FFmpeg). The data source reads the sealed file
    // by range through the core.
    implementation("androidx.media3:media3-exoplayer:1.11.1")
    implementation("androidx.media3:media3-ui-compose:1.11.1")
    // TASK-665: voice notes play on in the background — MediaSessionService,
    // the media notification and the lock screen controls. User approval
    // 2026-12-07; the same version as the rest of media3.
    implementation("androidx.media3:media3-session:1.11.1")
    // TASK-644: the glass of the bottom bars (blur from API 31, lens from 33).
    // Decision 2026-12-06. 2.0.1, not 2.0.2: 2.0.2 is built against
    // Compose 1.13 and would lift the whole Compose graph above our BOM (1.12.1).
    implementation("io.github.kyant0:backdrop:2.0.1")
    // TASK-769: the TLS stack of profile `t1`, bundled instead of the
    // platform's: it agrees on X25519MLKEM768 by default (2.7.0+) and names
    // the agreed group (`Conscrypt.getGroupName`, 2.9.0+); the platform
    // Conscrypt does neither below API 37. User approval 2026-12-15, this
    // artifact and version only. Apache-2.0; BoringSSL inside.
    implementation("org.conscrypt:conscrypt-android:2.10.0")

    testImplementation("junit:junit:4.13.2")
    // BUG-NEW-5: the suspend AppLockVault.verify() requires runTest for
    // plain JVM unit tests (without instrumented infrastructure).
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.11.0")
    // MOBILE-UI-SKILL: JVM screenshots of @Previews (Roborazzi + Robolectric).
    testImplementation(platform("androidx.compose:compose-bom:2026.09.00"))
    testImplementation("androidx.compose.ui:ui-test-junit4")
    testImplementation("org.robolectric:robolectric:4.17")
    testImplementation("io.github.takahirom.roborazzi:roborazzi:1.75.0")
    testImplementation("io.github.takahirom.roborazzi:roborazzi-compose:1.75.0")
    testImplementation("io.github.takahirom.roborazzi:roborazzi-compose-preview-scanner-support:1.75.0")
    testImplementation("io.github.sergio-sastre.ComposablePreviewScanner:android:0.9.3")

    // SEC-1c: on-device proof (a real Keystore cipher + ciphertext on disk
    // + legacy migration). Test scope only; it does not go into the APK.
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
    // Compose ui-test, versions from compose-bom.
    androidTestImplementation(platform("androidx.compose:compose-bom:2026.09.00"))
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}

// TASK-769: JVM unit tests keep Robolectric's own Conscrypt
// (conscrypt-openjdk-uber). Both jars hold `org.conscrypt.*`, and with the
// app's conscrypt-android first on the classpath Robolectric's provider set-up
// loads the Android-only `conscrypt_jni` and every Robolectric test fails with
// UnsatisfiedLinkError (measured: 986 failures in 187 classes).
configurations.matching { it.name.endsWith("UnitTestRuntimeClasspath") }.configureEach {
    exclude(group = "org.conscrypt", module = "conscrypt-android")
}

// PROD-ANDROID-FGS #3 (the decision 2026-09-10, AskUserQuestion): the second
// half of the design trade-off from network_security_config. The app allows cleartext to
// arbitrary node IPs — this is NOT a vulnerability (all Min traffic is encrypted by its own
// layer independently of TLS), but insurance against the OS cutting off a third-party
// library if it ever sends something in plain text. This task is insurance at BUILD time:
// it fails if an HTTP client (not HTTPS-only) third-party library lands on the classpath,
// i.e. if the cleartext permission itself would become a hole rather than just insurance.
//
// The list does not claim to be an exhaustive registry of all HTTP libraries in the world —
// it covers the real popular ones (OkHttp, Retrofit, Volley, Apache
// HttpClient and its Android fork, Ktor client).
val forbiddenHttpClientLibraries = listOf(
    "com.squareup.okhttp3" to null, // OkHttp 3/4/5
    "com.squareup.okhttp" to null, // OkHttp 2.x — a different groupId
    "com.squareup.retrofit2" to null, // Retrofit — typically on top of OkHttp
    "com.android.volley" to "volley",
    "org.apache.httpcomponents" to null, // Apache HttpClient/HttpCore 4.x
    "org.apache.httpcomponents.client5" to null, // Apache HttpClient 5.x
    "cz.msebera.android" to "httpclient", // Android fork of HttpClient (removed in API23 SDK)
    "io.ktor" to null, // ktor-client-* / ktor-http-*
)

val checkNoHttpClientLibraries by tasks.registering {
    group = "verification"
    description = "PROD-ANDROID-FGS #3: fails if a third-party HTTP client (not HTTPS-only) " +
        "library is linked into debugRuntimeClasspath."
    // Security gate, not a build optimisation — UP-TO-DATE must not stay silent
    // about a new classpath (see the general barrier about green on the previous cache).
    outputs.upToDateWhen { false }

    doLast {
        // configurations.getByName is deliberately inside doLast (execution time):
        // at configuration time the variant-specific AGP configurations ("debug…")
        // are not yet guaranteed to be registered under their name.
        //
        // We check debugRuntimeClasspath, not release: releaseRuntimeClasspath /
        // releaseAnnotationProcessorClasspath do not resolve at all in this tree —
        // `dependencyLocking { lockAllConfigurations() }` (`../build.gradle.kts`) requires
        // lock state that the release configurations do not have yet
        // (`./gradlew :app:assembleRelease` fails the same way right now, regardless of this task —
        // a pre-existing gap, not in the PROD-ANDROID-FGS scope). Besides implementation,
        // the dependencies{} block has one debugImplementation — ui-test-manifest (no network),
        // so debugRuntimeClasspath sees everything release would see, plus this manifest on top.
        val runtimeClasspath = configurations.getByName("debugRuntimeClasspath")
        val hits = runtimeClasspath.incoming.resolutionResult.allComponents
            .mapNotNull { it.moduleVersion }
            .filter { module ->
                forbiddenHttpClientLibraries.any { (group, artifact) ->
                    module.group == group && (artifact == null || module.name == artifact)
                }
            }
        if (hits.isNotEmpty()) {
            throw GradleException(
                "PROD-ANDROID-FGS #3: in debugRuntimeClasspath an HTTP client " +
                    "library: ${hits.joinToString { "${it.group}:${it.name}:${it.version}" }}. " +
                    "network_security_config allows cleartext to arbitrary node IPs as " +
                    "a safety net against a BUG IN OUR CODE (Min traffic is encrypted by its own layer regardless " +
                    "of TLS), not as an invitation for third-party code to use HTTP. Remove this " +
                    "dependency or replace it with an HTTPS-only alternative; if the library is really " +
                    "needed and is guaranteed not to use HTTP, add it to the exception here with a " +
                    "comment explaining why.",
            )
        }
    }
}

tasks.named("preBuild").configure {
    dependsOn(checkNoHttpClientLibraries)
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}
