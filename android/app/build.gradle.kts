// SPDX-License-Identifier: Apache-2.0
import java.io.FileInputStream
import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
    id("io.github.takahirom.roborazzi")
}

// Release-подпись: creds из gitignored keystore.properties (provision'ит build
// host / user — НЕ генерим prod-ключ односторонне).
//
// RELEASE-APK-DEBUG-SIGNED: нет файла → release подписывается debug-ключом,
// приватная часть которого есть у каждого разработчика Android SDK. Такой APK
// нельзя раздавать: любой соберёт «обновление», которое система примет.
// Ключ отложен решением автора, поэтому сборку не запрещаем, а **метим
// артефакт так, чтобы принять его за релизный было нечем** — см. блок
// `release {}` ниже.
val keystorePropsFile = rootProject.file("keystore.properties")
val keystoreProps = Properties().apply {
    if (keystorePropsFile.exists()) FileInputStream(keystorePropsFile).use { load(it) }
}

// VERSION-DRIFT: единственный источник версии продукта — `[workspace.package]
// version` в корневом Cargo.toml. Тот же приём, что `rustAddressLen` ниже, и по
// той же причине: пока номер стоял здесь литералом, Android ушёл на 0.0.14, Cargo
// остался на 0.0.1, и однажды версия поехала назад (0.4.0 → 0.0.7).
//
// Не нашли версию ⇒ падаем на конфигурации, а не собираем APK по молчаливо
// устаревшему литералу.
val cargoVersion: String = run {
    val src = rootProject.projectDir.parentFile.resolve("Cargo.toml")
    // Закрывающая кавычка записана классом ["], а не литералом: raw-строка,
    // оканчивающаяся кавычкой, даёт """" — валидно, но читается как опечатка.
    Regex("""^version\s*=\s*["](\d+)\.(\d+)\.(\d+)["]""", RegexOption.MULTILINE)
        .find(src.readText())
        ?.let { "${it.groupValues[1]}.${it.groupValues[2]}.${it.groupValues[3]}" }
        ?: throw GradleException(
            "VERSION-DRIFT: version не найден в ${src.path}. " +
                "Секцию [workspace.package] переименовали/переместили — почини " +
                "этот парсер, иначе версия APK снова разъедется с Rust молча.",
        )
}

// versionCode монотонно растёт вместе с semver (Play отвергает дубликат) и
// стабилен между ветками — в отличие от счётчика сборок. Схема
// major*10000 + minor*100 + patch: для 0.0.15 даёт 15, то есть на единицу выше
// уже установленного на устройствах 14. Разряды по 100 на minor/patch — потолок
// схемы, дальше 99 не считает; при подходе к нему менять схему, а не молча
// переполнять.
val appVersionCode = (project.findProperty("versionCode") as String?)?.toIntOrNull()
    ?: cargoVersion.split(".").map(String::toInt).let { (maj, min, pat) ->
        require(min < 100 && pat < 100) {
            "VERSION-DRIFT: minor/patch ≥ 100 не помещаются в схему versionCode " +
                "(major*10000 + minor*100 + patch), версия $cargoVersion"
        }
        maj * 10000 + min * 100 + pat
    }

// versionName = чистый semver. Кодовое имя фазы («-groupwire») убрано: по SemVer
// суффикс через дефис означает ПРЕ-релиз, сортирующийся НИЖЕ той же версии без
// него — обратное задуманному. Роль «отличить, что стоит на телефоне» уже
// выполняет BuildConfig.GIT_SHA ниже.
val appVersionName = (project.findProperty("versionName") as String?) ?: cargoVersion

// Короткий git-SHA в BuildConfig: позволяет отличать установленный билд в UI
// (stale sideload неразличим по статичному versionCode). Считается на этапе
// configure с безопасным fallback "unknown" (нет git / detached / ошибка).
val gitSha: String = try {
    providers.exec { commandLine("git", "rev-parse", "--short", "HEAD") }
        .standardOutput.asText.get().trim()
} catch (e: Exception) {
    "unknown"
}

// WIDTH-DRIFT S2 (FFI-CONST-SYNC): ширина протокольного адреса — единый
// источник в Rust (`min-identity::ADDRESS_LEN`). Kotlin-компилятор за границу
// не смотрит, поэтому значение вытаскивается здесь, на этапе конфигурации, и
// уезжает в BuildConfig; `AddressWidth` (единственная Kotlin-точка ширины)
// читает его оттуда. Так прод-код не может отстать от Rust'а литералом — ровно
// то, чем пять сайтов застряли на 16 байтах после расширения адреса до 24.
//
// Не нашли константу ⇒ падаем на конфигурации, а не собираем APK по молчаливо
// устаревшему значению: тихо неверная ширина хуже красной сборки.
val rustAddressLen: Int = run {
    val src = rootProject.projectDir.parentFile.resolve("crates/min-identity/src/lib.rs")
    val match = Regex("""pub\s+const\s+ADDRESS_LEN\s*:\s*usize\s*=\s*(\d+)\s*;""")
        .find(src.readText())
        ?: throw GradleException(
            "WIDTH-DRIFT: ADDRESS_LEN не найден в ${src.path}. " +
                "Константу переименовали/переместили — почини этот парсер, " +
                "иначе Kotlin-сторона снова разъедется с Rust молча.",
        )
    match.groupValues[1].toInt()
}

// KOTLIN-RUST-CONST-DUPLICATES-UNGUARDED: байт роли группы. `GroupRole.toU8()`
// (`GroupStore.kt`) — вторая копия `Role::to_u8` (`crates/min-node/src/roles.rs`),
// и едет она по FFI в `changeGroupRole`/`GroupRolesSnapshot`. Расхождение
// проявилось бы не отказом, а ТИХИМ понижением прав: `GroupRole.fromU8`
// fail-safe'ит неизвестный байт в `Member`.
//
// Тот же приём, что `rustAddressLen`: вытаскиваем соответствие из Rust-исходника
// на этапе конфигурации и сверяем тестом. Не нашли — падаем на конфигурации,
// а не собираем APK по молчаливо устаревшей копии.
val rustRoleWireBytes: String = run {
    val src = rootProject.projectDir.parentFile.resolve("crates/min-node/src/roles.rs")
    val text = src.readText()
    val body = Regex(
        """pub\s+fn\s+to_u8\s*\(\s*self\s*\)\s*->\s*u8\s*\{(.*?)\n    \}""",
        RegexOption.DOT_MATCHES_ALL,
    ).find(text)?.groupValues?.get(1)
        ?: throw GradleException(
            "ROLE-DRIFT: `Role::to_u8` не найден в ${src.path}. Функцию " +
                "переименовали/переместили — почини этот парсер, иначе байт роли " +
                "снова разъедется с Rust молча.",
        )
    val pairs = Regex("""Role::(\w+)\s*=>\s*(\d+)""").findAll(body)
        .map { "${it.groupValues[1]}=${it.groupValues[2]}" }
        .toList()
    if (pairs.isEmpty()) {
        throw GradleException("ROLE-DRIFT: в теле `Role::to_u8` не разобрана ни одна ветка (${src.path})")
    }
    pairs.joinToString(",")
}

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
        // WIDTH-DRIFT S2: см. `rustAddressLen` выше. Читать через
        // `AddressWidth`, а не напрямую.
        buildConfigField("int", "RUST_ADDRESS_LEN", "$rustAddressLen")
        // KOTLIN-RUST-CONST-DUPLICATES-UNGUARDED: см. `rustRoleWireBytes` выше.
        // Формат — `Owner=0,Admin=1,Member=2`; сверяет `GroupRoleWireTest`.
        buildConfigField("String", "RUST_ROLE_WIRE_BYTES", "\"$rustRoleWireBytes\"")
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
            // RELEASE-APK-DEBUG-SIGNED. Молчаливый фолбэк на debug-подпись
            // заменён на помеченный: суффикс уезжает и в applicationId, и в
            // versionName, поэтому такой APK (а) не встаёт обновлением поверх
            // настоящего `org.min.android`, (б) виден как debug-signed на
            // экране «О приложении» и в `adb shell pm list packages`.
            // Снимается появлением `keystore.properties`, не правкой этого
            // файла. Перебить в CI-подобном прогоне: `-PallowDebugSignedRelease`
            // не предусмотрен намеренно — обхода быть не должно.
            if (keystorePropsFile.exists()) {
                signingConfig = signingConfigs.getByName("release")
            } else {
                signingConfig = signingConfigs.getByName("debug")
                applicationIdSuffix = ".debugsigned"
                versionNameSuffix = "-DEBUGSIGNED-DO-NOT-DISTRIBUTE"
                project.logger.warn(
                    "RELEASE-APK-DEBUG-SIGNED: keystore.properties не найден " +
                        "(${keystorePropsFile.path}) — release-APK подписан " +
                        "ОТЛАДОЧНЫМ ключом. Артефакт помечен " +
                        "applicationId=.debugsigned / versionName=-DEBUGSIGNED-" +
                        "DO-NOT-DISTRIBUTE. Раздавать его людям нельзя.",
                )
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures {
        compose = true
        // AGP 8 требует явный флаг для генерации BuildConfig (VERSION_NAME/
        // VERSION_CODE/GIT_SHA — показываем версию билда на экране «О приложении»).
        buildConfig = true
    }
    // MOBILE-UI-SKILL: Roborazzi renders every @Preview on the JVM (Robolectric);
    // generated tests need merged resources to resolve strings and themes.
    testOptions {
        unitTests {
            isIncludeAndroidResources = true
            all {
                it.systemProperties["robolectric.pixelCopyRenderMode"] = "hardware"
            }
        }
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
    // material3 stopped pulling the icon set in transitively (BOM 2026.09);
    // the screens use Icons.* from here.
    implementation("androidx.compose.material:material-icons-core")
    // @Preview annotations only (MOBILE-UI-SKILL); no tooling runtime in the APK.
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.core:core-ktx:1.19.1")
    implementation("androidx.navigation:navigation-compose:2.10.2")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.11.0")
    // MSGR-APPLOCK A4: ProcessLifecycleOwner (relock ТОЛЬКО при фоне
    // всего процесса — не при picker/scanner external-Activity; иначе
    // ломался бы каждый attach, advisor) + BiometricPrompt (требует
    // FragmentActivity; тянет androidx.fragment транзитивно).
    implementation("androidx.lifecycle:lifecycle-process:2.11.0")
    implementation("androidx.biometric:biometric:1.1.0")
    // biometric:1.1.0 тянет fragment:1.2.5 (старый — ломает
    // registerForActivityResult lint/runtime). Явно поднимаем до
    // версии, выровненной с activity-compose 1.13.x / lifecycle 2.11.x.
    implementation("androidx.fragment:fragment:1.9.1")
    implementation("com.google.zxing:core:3.5.3") // QR encode (no camera)
    implementation("com.journeyapps:zxing-android-embedded:4.3.0") // QR scan (UX-C)
    implementation("com.jakewharton.timber:timber:5.0.1") // structured logging

    testImplementation("junit:junit:4.13.2")
    // BUG-NEW-5: suspend AppLockVault.verify() требует runTest для
    // плоских plain-JVM unit-тестов (без instrumented-инфры).
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.11.0")
    // MOBILE-UI-SKILL: JVM screenshots of @Previews (Roborazzi + Robolectric).
    testImplementation(platform("androidx.compose:compose-bom:2026.09.00"))
    testImplementation("androidx.compose.ui:ui-test-junit4")
    testImplementation("org.robolectric:robolectric:4.17")
    testImplementation("io.github.takahirom.roborazzi:roborazzi:1.75.0")
    testImplementation("io.github.takahirom.roborazzi:roborazzi-compose:1.75.0")
    testImplementation("io.github.takahirom.roborazzi:roborazzi-compose-preview-scanner-support:1.75.0")
    testImplementation("io.github.sergio-sastre.ComposablePreviewScanner:android:0.9.3")

    // SEC-1c: on-device proof (реальный Keystore-cipher + ciphertext-на-диске
    // + legacy-миграция). Только test-scope, в APK не попадает.
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
    // Compose ui-test, versions from compose-bom.
    androidTestImplementation(platform("androidx.compose:compose-bom:2026.09.00"))
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}

// PROD-ANDROID-FGS #3 (решение автора 2026-09-10, AskUserQuestion): вторая
// половина design-tradeoff'а из network_security_config. Приложение разрешает
// cleartext на произвольные node-IP — это НЕ уязвимость (весь трафик Min
// шифрован своим слоем независимо от TLS), а страховка от того, что ОС
// оборвёт стороннюю библиотеку, если та однажды пошлёт что-то открытым
// текстом. Эта задача — страховка на СБОРКЕ: падает, если в classpath попала
// HTTP-клиентская (а не HTTPS-only) сторонняя библиотека, то есть если само
// разрешение cleartext стало бы дырой, а не только подстраховкой.
//
// Список не претендует на исчерпывающий реестр всех HTTP-библиотек мира —
// покрывает реально существующие популярные (OkHttp, Retrofit, Volley, Apache
// HttpClient и его Android-форк, Ktor client).
val forbiddenHttpClientLibraries = listOf(
    "com.squareup.okhttp3" to null, // OkHttp 3/4/5
    "com.squareup.okhttp" to null, // OkHttp 2.x — другой groupId
    "com.squareup.retrofit2" to null, // Retrofit — типично поверх OkHttp
    "com.android.volley" to "volley",
    "org.apache.httpcomponents" to null, // Apache HttpClient/HttpCore 4.x
    "org.apache.httpcomponents.client5" to null, // Apache HttpClient 5.x
    "cz.msebera.android" to "httpclient", // Android-форк HttpClient (после удаления из API23 SDK)
    "io.ktor" to null, // ktor-client-* / ktor-http-*
)

val checkNoHttpClientLibraries by tasks.registering {
    group = "verification"
    description = "PROD-ANDROID-FGS #3: падает, если в debugRuntimeClasspath " +
        "влинкована HTTP-клиентская (не HTTPS-only) сторонняя библиотека."
    // Гейт безопасности, не оптимизация сборки — UP-TO-DATE не должен молчать
    // про новый classpath (см. общий барьер про зелёное на прежнем кэше).
    outputs.upToDateWhen { false }

    doLast {
        // configurations.getByName — намеренно внутри doLast (execution time):
        // на configuration time variant-специфичные конфигурации AGP ("debug…")
        // ещё не гарантированно зарегистрированы под своим именем.
        //
        // Проверяем debugRuntimeClasspath, не release: releaseRuntimeClasspath /
        // releaseAnnotationProcessorClasspath на этом дереве вообще не
        // резолвятся — `dependencyLocking { lockAllConfigurations() }`
        // (`../build.gradle.kts`) требует lock-state, которого для
        // release-конфигураций ещё нет (`./gradlew :app:assembleRelease` падает
        // тем же способом уже сейчас, независимо от этой задачи —
        // пред-существующий пробел, не в скоупе PROD-ANDROID-FGS). Кроме
        // implementation, в dependencies{} один debugImplementation —
        // ui-test-manifest (без сети), поэтому debugRuntimeClasspath
        // видит всё, что видел бы release, и этот манифест сверху.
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
                "PROD-ANDROID-FGS #3: в debugRuntimeClasspath обнаружена HTTP-клиентская " +
                    "библиотека: ${hits.joinToString { "${it.group}:${it.name}:${it.version}" }}. " +
                    "network_security_config разрешает cleartext на произвольные node-IP как " +
                    "страховку от ОШИБКИ НАШЕГО кода (трафик Min шифрован своим слоем независимо " +
                    "от TLS) — а не как приглашение стороннему коду ходить по HTTP. Убери эту " +
                    "зависимость либо замени HTTPS-only аналогом; если библиотека действительно " +
                    "нужна и гарантированно не ходит по HTTP, занеси её в исключение здесь с " +
                    "комментарием почему.",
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
