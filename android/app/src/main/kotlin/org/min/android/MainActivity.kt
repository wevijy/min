// SPDX-License-Identifier: Apache-2.0
package org.min.android

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.fragment.app.FragmentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.exclude
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import org.min.android.di.AppContainer
import org.min.android.navigation.MinNavGraph
import org.min.android.service.MinBinder
import org.min.android.service.MinService
import org.min.android.ui.applock.LockGateScreen
import org.min.android.ui.recovery.RecoveryGateScreen
import org.min.android.ui.theme.MinTheme

/**
 * Единственная Activity. Биндит MinService по lifecycle (onStart/onStop) и
 * публикует binder в [AppContainer]; ViewModel'и читают его реактивно.
 * NodeApi напрямую не трогает (владелец — MinApp singleton, decision A).
 */
class MainActivity : FragmentActivity() {

    private var bound = false
    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            AppContainer.setBinder(service as? MinBinder)
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            AppContainer.setBinder(null)
        }
    }

    private val notifPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { /* silent if denied */ }

    // Шаг 6 S4: BLE-права (API31+ SCAN/ADVERTISE/CONNECT). Silent-deny —
    // узел работает по Wi-Fi/TCP без BLE (graceful degrade в BleRadioManager).
    private val blePermission =
        registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { /* silent */ }

    // MSGR-APPLOCK A4: vault + реактивное «замок включён». `isEnabled()`
    // не реактивен сам по себе → держим snapshot-state-поле,
    // обновляемое в onStart() (возврат из фона / после включения в
    // Settings → recomposition gate'а).
    private val appLockVault by lazy { AppLockVault.real(MinApp.from(this).prefs) }
    private val lockEnabled = mutableStateOf(false)

    // IDEXPORT #1: тот же singleton, что Settings-logout и RecoveryGate
    // (MinApp.recoverySession). `requires` StateFlow → перекомпозиция
    // gate'а сразу при logout (foreground, без backgrounding).
    private val recoverySession by lazy { MinApp.from(this).recoverySession }

    // MSGR-NOTIFY N2: deep-link из single-sender нотифа → прямо в чат.
    // snapshot-state (тёплый onNewIntent → recomposition). Extras
    // срезаются с intent СРАЗУ (advisor): иначе ротация (Activity
    // recreate, поле сброшено в null, но getIntent() прежний) повторно
    // навигировала бы в чат. После навигации nav-граф зовёт
    // onDeepLinkConsumed → null (защита от re-nav на lock/unlock-цикле).
    private val pendingChat = mutableStateOf<Pair<String, String>?>(null)

    /**
     * Считать и СРЕЗАТЬ chat-extra из intent. Идемпотентно: повторный
     * вызов после Activity-recreate вернёт null — «consumed» живёт в
     * самом intent, не в volatile-поле.
     */
    private fun consumeChatExtra() {
        val i = intent ?: return
        val hash = i.getStringExtra(MinService.EXTRA_OPEN_CHAT_HASH) ?: return
        val name = i.getStringExtra(MinService.EXTRA_OPEN_CHAT_NAME).orEmpty()
        i.removeExtra(MinService.EXTRA_OPEN_CHAT_HASH)
        i.removeExtra(MinService.EXTRA_OPEN_CHAT_NAME)
        pendingChat.value = hash to name
    }

    // ONBOARD-1: deep-link `min://intro?c=...` (визитка-ссылка) → экран
    // обмена. Зеркалит MSGR-NOTIFY N2 выше: snapshot-state + срез из intent
    // СРАЗУ, а не только "чей это intent" — иначе Activity-recreate
    // (ротация, lock/unlock) повторно навигировал бы в экран визитки.
    // Полную проверку (формат `c=`, магия, подписи) этот класс не делает —
    // её единственный владелец IntroUri.parse → intro_card_import (Rust);
    // здесь только "какая это из четырёх схем", то же решение, что в
    // manifest data-фильтре.
    private val pendingIntroLink = mutableStateOf<String?>(null)

    /** Считать и СРЕЗАТЬ intro-ссылку из intent.data. Идемпотентно, как выше. */
    private fun consumeIntroLink() {
        val i = intent ?: return
        val uri = i.data ?: return
        if (uri.scheme != "min" || uri.host != "intro") return
        i.data = null
        pendingIntroLink.value = uri.toString()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        consumeChatExtra()
        consumeIntroLink()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // FT-7: edge-to-edge. targetSdk35 форсит edge-to-edge; делаем бары
        // прозрачными ЯВНО (иначе непрозрачный windowBackground темы рисует
        // белую полосу за статус-баром). Auto-detectDarkMode по uiMode
        // совпадает с isSystemInDarkTheme в MinTheme → контраст иконок баров
        // корректен в обоих режимах.
        enableEdgeToEdge()
        // SCRSEC-2: базовый FLAG_SECURE окна = тоггл B (self-block, default
        // OFF). Экран чата добавляет per-screen причину (peer-noss) через
        // setScreenSecure(true). Применяем до setContent, чтобы окно создалось
        // в корректном состоянии.
        setScreenSecure(false)
        maybeRequestNotifications()
        maybeRequestBlePermissions()
        lockEnabled.value = appLockVault.isEnabled()
        consumeChatExtra()
        consumeIntroLink()
        setContent {
            // IFACE-BACKING: тема/акцент/размер текста из InterfaceStore
            // (snapshot-state) → весь UI перекомпозируется при смене настройки.
            val iface = MinApp.from(this).interfaceStore
            val useDark = when (iface.themeMode) {
                InterfaceStore.ThemeMode.SYSTEM -> isSystemInDarkTheme()
                InterfaceStore.ThemeMode.LIGHT -> false
                InterfaceStore.ThemeMode.DARK -> true
            }
            MinTheme(
                useDarkTheme = useDark,
                accentIndex = iface.accentIndex,
                textScale = iface.textScale,
            ) {
                Surface(
                    // FT-7: Surface заполняет весь экран БЕЗ inset'а — брендовый
                    // background рисуется edge-to-edge (в т.ч. за прозрачным
                    // статус-баром, убирая белую полосу). safeDrawingPadding
                    // переехал на внутренний Box → инсетится только контент
                    // (нижний navigation-bar inset сохранён, он часть safeDrawing).
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    // FT-net bug-3: IME исключён из root-инсета — окно и так
                    // ресайзится под клавиатуру (adjustResize); без exclude
                    // ime-инсет применялся дважды (контент уезжал на ~2 высоты
                    // клавиатуры вверх, оставляя пустую полосу). Системные бары
                    // и cutout инсетим как раньше (FT-7 edge-to-edge цел).
                    Box(
                        modifier = Modifier.windowInsetsPadding(
                            WindowInsets.safeDrawing.exclude(WindowInsets.ime),
                        ),
                    ) {
                    // MSGR-APPLOCK A3/A4: gate перекрывает ВЕСЬ UI пока
                    // PIN не введён. `lockEnabled` = snapshot-state поле
                    // Activity (обновляется в onStart → recomposition на
                    // возврате из фона / после включения в Settings).
                    // `unlocked` = сеансовый флаг (ProcessLifecycleOwner
                    // ON_STOP → AppContainer.lock()).
                    val enabled by lockEnabled
                    val unlocked by AppContainer.unlocked.collectAsState()
                    // IDEXPORT #1: RecoveryGate ПЕРЕД LockGate —
                    // recovery фундаментальнее (нет DEK → узел не
                    // работает → PIN не релевантен). onReauthed =
                    // onOnboardingComplete (startNodeService+bindNode:
                    // та же «поднять узел» семантика; флаг уже снят
                    // completeReauth → canRunNode=true).
                    val requires by recoverySession.requires.collectAsState()
                    if (requires) {
                        RecoveryGateScreen(
                            session = recoverySession,
                            onReauthed = { onOnboardingComplete() },
                        )
                    } else if (enabled && !unlocked) {
                        LockGateScreen(
                            vault = appLockVault,
                            onUnlocked = {
                                AppContainer.setUnlocked(true)
                                // SEC-9: разблокировка Rust-стороны после
                                // успешного PIN/биометрии — DEK берём из
                                // Keystore-обёрнутого blob'а (IdentityDek уже
                                // развёрнут раз при создании NodeApi; здесь
                                // повторно загружаем для FFI). load() возвращает
                                // null если sec1_dek_* пуст (legacy/no-DEK install)
                                // — тогда unlock пропускаем, Store работает в
                                // legacy-passthrough режиме (`dek=None,
                                // locked=false` после lock_dek() выше).
                                IdentityDek.load(this@MainActivity)?.let { dek ->
                                    MinApp.from(this@MainActivity).unlockNodeDekAsync(dek)
                                }
                            },
                        )
                    } else {
                        MinNavGraph(
                            // IDEXPORT #1: читать live, НЕ захват 1× в
                            // onCreate — gate-toggle (RecoveryGate/
                            // LockGate → MinNavGraph) пересоздаёт граф;
                            // stale `onboarded`=false (процесс, делавший
                            // онбординг) регрессировал бы re-auth в
                            // онбординг (баг найден on-device).
                            isOnboarded = MinApp.from(this@MainActivity).isOnboarded,
                            onOnboarded = ::onOnboardingComplete,
                            deepLinkChat = pendingChat.value,
                            onDeepLinkConsumed = { pendingChat.value = null },
                            deepLinkIntro = pendingIntroLink.value,
                            onDeepLinkIntroConsumed = { pendingIntroLink.value = null },
                        )
                    }
                    }
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        // MSGR-APPLOCK A4: пере-читать «замок включён» на каждый ON_START
        // (возврат из фона / включили в Settings) → recomposition gate'а.
        // Relock делает ProcessLifecycleOwner ON_STOP (AppContainer.lock()).
        lockEnabled.value = appLockVault.isEnabled()
        // SEC-9 bug-A фикс: ON_STOP ВСЕГДА зануляет DEK (защита от дампа
        // памяти). Восстановление (`unlockDek`) было привязано ТОЛЬКО к
        // LockGate.onUnlocked — т.е. срабатывало лишь когда задан PIN. Без
        // PIN (дефолт) LockGate не показывается → DEK оставался None →
        // любой `read_identity` (start_combined/start_ble транспорт-рестарт,
        // history-load, send) падал «DEK не предоставлен»: ломалась и
        // переписка, И discovery (узел не мог пере-стартовать announce).
        // Фикс: когда app-lock ВЫКЛ — восстановить DEK прямо здесь (DEK из
        // Android Keystore, PIN не нужен). Идемпотентно (unlockDek повторно =
        // no-op). Если PIN ЗАДАН — НЕ трогаем: LockGate остаётся security-
        // границей и сам зовёт unlockNodeDekAsync после ввода PIN.
        if (!lockEnabled.value) {
            IdentityDek.load(this)?.let { dek ->
                MinApp.from(this).unlockNodeDekAsync(dek)
            }
        }
        // До онбординга / без identity узла нет — не биндим (Service не
        // создаётся, нет idle-FGS). Тот же предикат, что и FGS-старт в MinApp.
        if (MinApp.from(this).canRunNode()) bindNode()
    }

    private fun bindNode() {
        if (bound) return
        bindService(Intent(this, MinService::class.java), connection, Context.BIND_AUTO_CREATE)
        bound = true
    }

    /** Вызывается nav-графом при завершении онбординга: поднять + забиндить узел. */
    fun onOnboardingComplete() {
        MinApp.from(this).startNodeService()
        bindNode()
    }

    /**
     * IDEXPORT #1 B2-logout teardown (вызывает RecoverySettingsScreen
     * после `recoverySession.logout()`). Активити — владелец bind-
     * lifecycle, поэтому stop+unbind тут: иначе bound-Service НЕ
     * уничтожается по `stopSelf()` (Android держит bound-сервис живым),
     * старый `NodeApi` висит остановленным, а на re-auth `startService`
     * не пересоздаёт инстанс → узел не поднимется. unbind → Service
     * onDestroy → старый `Arc<NodeApi>` refcount→0 → Rust `Drop`
     * (зануляет DEK + гасит runtime; best-effort, реальная B2-граница
     * = disk-wipe `sec1_dek_*`, уже сделан атомарно в `logout()`).
     * `requires` StateFlow уже true → UI в RecoveryGate. На re-auth
     * `onOnboardingComplete()` поднимет СВЕЖИЙ Service+NodeApi.
     */
    fun onRecoveryLogout() {
        startService(
            Intent(this, MinService::class.java).setAction(MinService.ACTION_STOP),
        )
        if (bound) {
            unbindService(connection)
            bound = false
            AppContainer.setBinder(null)
        }
        MinApp.from(this).resetNode()
    }

    /**
     * IDEXPORT #3-S3 restore teardown (шаг A). Симметрично
     * [onRecoveryLogout]: stop+unbind → Service onDestroy → старый
     * `Arc<NodeApi>` (со СТАРЫМ device-DEK) refcount→0 → Rust `Drop`
     * зануляет DEK+runtime. Без unbind'а bound-Service пережил бы
     * `stopSelf()` → restore поднял бы новый NodeApi поверх живого
     * старого (старый DEK, нечитаемый restored-архив). После
     * [BackupRestore] шага E экран зовёт [onOnboardingComplete] (F):
     * свежий Service+NodeApi, `IdentityDek.getOrCreate` отдаст уже
     * сохранённый (шаг C) backup-DEK.
     */
    fun onRestoreTeardown() {
        startService(
            Intent(this, MinService::class.java).setAction(MinService.ACTION_STOP),
        )
        if (bound) {
            unbindService(connection)
            bound = false
            AppContainer.setBinder(null)
        }
        MinApp.from(this).resetNode()
    }

    override fun onStop() {
        super.onStop()
        if (bound) {
            unbindService(connection)
            bound = false
            AppContainer.setBinder(null)
        }
    }

    /**
     * SCRSEC-2: пересчитать FLAG_SECURE окна. `secure = B (self-block pref) ||
     * extraSecure`, где `extraSecure` — per-screen причина (на экране чата =
     * собеседник попросил не скринить, `peerNoScreenshot`). Идемпотентно,
     * зовётся из onCreate (`false` = база), Privacy-тогла B и DisposableEffect
     * ChatScreen (вход/выход чата). Single-Activity ⇒ окно одно, флаг ставит
     * активный экран; recents-thumbnail затирается тем же флагом.
     */
    fun setScreenSecure(extraSecure: Boolean) {
        lastExtraSecure = extraSecure
        // `APPLOCK-DOES-NOT-BLANK-RECENTS-SNAPSHOT`: в формуле не было замка,
        // а снимок задачи система делает ДО гейта. Решение — в
        // [ScreenSecurityPolicy] (там же и проверяется).
        val policy = ScreenSecurityPolicy.decide(
            selfBlock = MinApp.from(this).selfScreenSecurity,
            extraSecure = extraSecure,
            appLockEnabled = appLockVault.isEnabled(),
            sdkInt = Build.VERSION.SDK_INT,
            secretShown = secretHolders > 0,
        )
        if (policy.flagSecure) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            setRecentsScreenshotEnabled(policy.recentsSnapshot)
        }
    }

    /**
     * Последняя причина текущего экрана — чтобы пересчитать политику, не
     * потеряв её. Замок включают, не покидая приложения, поэтому формулу
     * надо пересобрать перед снимком задачи, а не только на входе в экран.
     */
    private var lastExtraSecure = false

    /**
     * TASK-194: how many composables currently show a secret (recovery phrase,
     * backup password). A counter, not a flag: [setScreenSecure] is also driven
     * by ChatScreen's dispose, and nested secret screens release independently.
     */
    private var secretHolders = 0

    /** Hold ([on] = true) or release the secure window for a secret on screen. */
    fun holdSecretOnScreen(on: Boolean) {
        secretHolders = (secretHolders + if (on) 1 else -1).coerceAtLeast(0)
        setScreenSecure(lastExtraSecure)
    }

    override fun onPause() {
        super.onPause()
        // Снимок для «Недавних» система делает при уходе в фон: политику
        // пересчитываем здесь, иначе включённый в этой же сессии app-lock
        // применился бы только со следующего запуска.
        setScreenSecure(lastExtraSecure)
    }

    // SCRSEC-2 M3: детект скриншота окна через ScreenCaptureCallback (API 34+).
    private var screenCaptureCb: Activity.ScreenCaptureCallback? = null

    /**
     * SCRSEC-2 M3: слушать скриншоты текущего окна (только API 34+). Callback
     * срабатывает ЛИШЬ если окно НЕ FLAG_SECURE (иначе скрин физически
     * невозможен) ⇒ это fallback-путь при A=OFF. ChatScreen вызывает на входе
     * в чат; `onCapture` шлёт пиру `min:ss_taken`. Идемпотентно (один cb).
     */
    fun startScreenshotDetection(onCapture: () -> Unit) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return
        if (screenCaptureCb != null) return
        val cb = Activity.ScreenCaptureCallback { onCapture() }
        screenCaptureCb = cb
        registerScreenCaptureCallback(mainExecutor, cb)
    }

    /** SCRSEC-2 M3: перестать слушать скриншоты (выход из чата). */
    fun stopScreenshotDetection() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return
        screenCaptureCb?.let { unregisterScreenCaptureCallback(it) }
        screenCaptureCb = null
    }

    private fun maybeRequestNotifications() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        val granted = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.POST_NOTIFICATIONS,
        ) == PackageManager.PERMISSION_GRANTED
        if (granted) return
        // Повторный показ (юзер отклонял) → объясняем, ЗАЧЕМ нужно: FGS-узел
        // не может работать в фоне без своей нотификации.
        if (shouldShowRequestPermissionRationale(Manifest.permission.POST_NOTIFICATIONS)) {
            AlertDialog.Builder(this)
                .setMessage(R.string.perm_notif_rationale)
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
        } else {
            notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    /**
     * Шаг 6 S4: запросить BLE-права (API31+: SCAN/ADVERTISE/CONNECT).
     * pre-12 BLE-скан идёт через FINE_LOCATION (legacy) — там
     * отдельный flow не делаем (Wi-Fi/TCP покрывает MVP). Silent-deny:
     * [BleRadioManager] gracefully no-op'ит без прав.
     */
    private fun maybeRequestBlePermissions() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return
        val perms = arrayOf(
            Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.BLUETOOTH_ADVERTISE,
            Manifest.permission.BLUETOOTH_CONNECT,
        )
        val allGranted = perms.all {
            ContextCompat.checkSelfPermission(this, it) ==
                PackageManager.PERMISSION_GRANTED
        }
        if (allGranted) return
        if (perms.any { shouldShowRequestPermissionRationale(it) }) {
            AlertDialog.Builder(this)
                .setMessage(R.string.perm_ble_rationale)
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    blePermission.launch(perms)
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
        } else {
            blePermission.launch(perms)
        }
    }
}
