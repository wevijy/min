import java.io.FileInputStream
import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Release-подпись: creds из gitignored keystore.properties (provision'ит build
// host / user — НЕ генерим prod-ключ односторонне). Нет файла → release
// падает обратно на debug-signing (dev-verify; для prod обязателен реальный).
val keystorePropsFile = rootProject.file("keystore.properties")
val keystoreProps = Properties().apply {
    if (keystorePropsFile.exists()) FileInputStream(keystorePropsFile).use { load(it) }
}

// versionCode/Name из единого источника, переопределяемы CI через
// -PversionCode=N -PversionName=x.y.z. Схема: versionCode монотонно растёт
// (Play отвергает дубликат), versionName = semver + фаза.
val appVersionCode = (project.findProperty("versionCode") as String?)?.toIntOrNull() ?: 13
val appVersionName = (project.findProperty("versionName") as String?) ?: "0.0.13-attachpersist"

// Короткий git-SHA в BuildConfig: позволяет отличать установленный билд в UI
// (stale sideload неразличим по статичному versionCode). Считается на этапе
// configure с безопасным fallback "unknown" (нет git / detached / ошибка).
val gitSha: String = try {
    providers.exec { commandLine("git", "rev-parse", "--short", "HEAD") }
        .standardOutput.asText.get().trim()
} catch (e: Exception) {
    "unknown"
}

android {
    namespace = "org.min.android"
    compileSdk = 35

    defaultConfig {
        applicationId = "org.min.android"
        minSdk = 26
        targetSdk = 35
        versionCode = appVersionCode
        versionName = appVersionName
        buildConfigField("String", "GIT_SHA", "\"$gitSha\"")
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    signingConfigs {
        create("release") {
            if (keystorePropsFile.exists()) {
                storeFile = file(keystoreProps.getProperty("storeFile"))
                storePassword = keystoreProps.getProperty("storePassword")
                keyAlias = keystoreProps.getProperty("keyAlias")
                keyPassword = keystoreProps.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        debug {
            isMinifyEnabled = false
        }
        release {
            isMinifyEnabled = true
            // shrinkResources включим после того, как minify+R8 зелёные на
            // устройстве (advisor: сначала minify-only, затем ужимать).
            isShrinkResources = false
            isDebuggable = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            signingConfig =
                if (keystorePropsFile.exists()) signingConfigs.getByName("release")
                else signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
        // AGP 8 требует явный флаг для генерации BuildConfig (VERSION_NAME/
        // VERSION_CODE/GIT_SHA — показываем версию билда на экране «О приложении»).
        buildConfig = true
    }
}

dependencies {
    implementation(project(":min-core"))

    implementation(platform("androidx.compose:compose-bom:2024.09.00"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.9.2")
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.navigation:navigation-compose:2.8.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.6")
    // MSGR-APPLOCK A4: ProcessLifecycleOwner (relock ТОЛЬКО при фоне
    // всего процесса — не при picker/scanner external-Activity; иначе
    // ломался бы каждый attach, advisor) + BiometricPrompt (требует
    // FragmentActivity; тянет androidx.fragment транзитивно).
    implementation("androidx.lifecycle:lifecycle-process:2.8.6")
    implementation("androidx.biometric:biometric:1.1.0")
    // biometric:1.1.0 тянет fragment:1.2.5 (старый — ломает
    // registerForActivityResult lint/runtime). Явно поднимаем до
    // версии, выровненной с activity-compose 1.9.x / lifecycle 2.8.x.
    implementation("androidx.fragment:fragment:1.8.4")
    implementation("com.google.zxing:core:3.5.3") // QR encode (no camera)
    implementation("com.journeyapps:zxing-android-embedded:4.3.0") // QR scan (UX-C)
    implementation("com.jakewharton.timber:timber:5.0.1") // structured logging

    testImplementation("junit:junit:4.13.2")
    // BUG-NEW-5: suspend AppLockVault.verify() требует runTest для
    // плоских plain-JVM unit-тестов (без instrumented-инфры).
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.8.1")

    // SEC-1c: on-device proof (реальный Keystore-cipher + ciphertext-на-диске
    // + legacy-миграция). Только test-scope, в APK не попадает.
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test:runner:1.6.2")
}
