package org.min.android

import android.app.Application
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.ApplicationInfo
import androidx.core.content.ContextCompat
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import org.min.android.di.AppContainer
import org.min.android.service.MinService
import timber.log.Timber
import uniffi.min_ffi.NodeApi

/**
 * Application + interim DI-holder (Phase 4c, pre-Service).
 *
 * `nodeApi` — app-scoped singleton (lifetime = process). НЕ закрывается
 * (`.use{}`) намеренно: tokio-runtime внутри живёт всё время работы приложения;
 * владение уедет в MinService в Phase 4d. SharedPreferences `min_prefs`
 * хранит флаг онбординга и имя активной identity.
 */
class MinApp : Application() {

    override fun onCreate() {
        super.onCreate()
        // Timber только в debug-сборке: release (isDebuggable=false) НЕ сажает
        // дерево → ноль логов в logcat (privacy: без секретов в проде).
        if (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0) {
            Timber.plant(Timber.DebugTree())
        }
        // MSGR-APPLOCK A4: relock когда ВЕСЬ процесс ушёл в фон.
        // ProcessLifecycleOwner.ON_STOP файрит только при настоящем
        // backgrounding (task switcher/home), НЕ при transient
        // Activity-переходе (photo/file picker, QR-scanner, intent-
        // result) — иначе каждый attach под замком терял бы результат
        // (advisor-критфикс vs наивный MainActivity.onStop).
        ProcessLifecycleOwner.get().lifecycle.addObserver(
            object : DefaultLifecycleObserver {
                override fun onStop(owner: LifecycleOwner) {
                    AppContainer.lock()
                }
            },
        )
        // FGS только когда есть что гонять: до онбординга / без identity узла
        // нет — не показываем idle-нотификацию и не создаём Service впустую.
        // После онбординга Service поднимает MainActivity.onOnboardingComplete().
        if (canRunNode()) startNodeService()
    }

    /**
     * Единый предикат «узел может работать»: онбординг пройден И есть активная
     * identity. Используется И в [onCreate] (FGS-старт), И в
     * MainActivity.onStart (bind) — рассинхрон гейтов мог дать bind без
     * upstream startForegroundService → FGS-exception на API 31+.
     */
    fun canRunNode(): Boolean =
        isOnboarded && activeIdentity != null && !requiresPassphrase

    /**
     * Persistent foreground Service — mesh-доставка не прерывается при закрытии
     * UI (blueprint decision 8). Идемпотентно. Service сам зовёт startForeground.
     */
    fun startNodeService() {
        ContextCompat.startForegroundService(this, Intent(this, MinService::class.java))
    }

    // SEC-1 (Slice 3): device-DEK из AndroidKeyStore-обёрнутого ключа →
    // Rust запечатывает <name>.identity at-rest. Legacy plaintext-файл
    // мигрируется в sealed при первой загрузке (Rust read_identity).
    //
    // IDEXPORT #1: resettable holder (НЕ `by lazy` — её нельзя сбросить).
    // logout → [resetNode] роняет последнюю Kotlin-ссылку: после
    // teardown'а Service'а Arc<NodeApi> refcount→0 → Rust `Drop` зануляет
    // DEK + гасит tokio-runtime (best-effort in-mem wipe; реальная
    // B2-граница = disk-wipe `sec1_dek_*`). Call-site'ы `app.nodeApi`
    // не меняются (property-синтаксис сохранён) — ноль ripple.
    @Volatile
    private var _nodeApi: NodeApi? = null
    private val nodeApiLock = Any()

    val nodeApi: NodeApi
        get() = _nodeApi ?: synchronized(nodeApiLock) {
            _nodeApi ?: NodeApi(filesDir.absolutePath, IdentityDek.getOrCreate(this))
                .also { _nodeApi = it }
        }

    /** Сбросить holder (logout). Следующий доступ создаст свежий NodeApi. */
    fun resetNode() {
        synchronized(nodeApiLock) { _nodeApi = null }
    }

    /** IDEXPORT #1 recovery-сеанс (StateFlow + атомарные переходы). */
    val recoverySession: RecoverySession by lazy { RecoverySession.real(prefs) }

    /** B2: после logout'а узел НЕ стартует, пока не введён recovery-пароль. */
    val requiresPassphrase: Boolean
        get() = prefs.getBoolean(RecoverySession.KEY_REQUIRES_PASSPHRASE, false)

    val prefs: SharedPreferences by lazy {
        getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    }

    var isOnboarded: Boolean
        get() = prefs.getBoolean(KEY_ONBOARDED, false)
        set(value) = prefs.edit().putBoolean(KEY_ONBOARDED, value).apply()

    var activeIdentity: String?
        get() = prefs.getString(KEY_ACTIVE_ID, null)
        set(value) = prefs.edit().putString(KEY_ACTIVE_ID, value).apply()

    var lastNodeAddress: String?
        get() = prefs.getString(KEY_LAST_ADDR, null)
        set(value) = prefs.edit().putString(KEY_LAST_ADDR, value).apply()

    /**
     * Hex destination-hash propagation-ноды (Шаг 4.5 Phase 5). Публичный
     * адрес (не секрет) → plain prefs как [lastNodeAddress]. Сеттер сразу
     * перезаписывает `<filesDir>/config.toml` (`[propagation] node_dest_hex`)
     * — FFI читает его свежим на каждом `start_*`; пусто → файл пустой →
     * Rust defaults (propagation off).
     */
    var propagationNodeHex: String?
        get() = prefs.getString(KEY_PROP_NODE, null)
        set(value) {
            prefs.edit().putString(KEY_PROP_NODE, value).apply()
            NodeConfig.write(filesDir, value)
        }

    /**
     * MSGR-SCRSEC: FLAG_SECURE вкл/выкл. Privacy-first дефолт = `true`
     * (скриншоты/запись экрана/recents-thumbnail заблокированы) —
     * Signal-style opt-out. Не секрет (UI-настройка) → plain prefs,
     * как [lastNodeAddress]. Применяет [MainActivity.applyScreenSecurity].
     */
    var screenSecurity: Boolean
        get() = prefs.getBoolean(KEY_SCRSEC, true)
        set(value) = prefs.edit().putBoolean(KEY_SCRSEC, value).apply()

    companion object {
        const val PREFS = "min_prefs"
        const val KEY_ONBOARDED = "onboarded"
        const val KEY_ACTIVE_ID = "active_identity"
        const val KEY_LAST_ADDR = "last_node_address"
        const val KEY_PROP_NODE = "propagation_node_hex"
        const val KEY_SCRSEC = "screen_security"

        fun from(context: Context): MinApp = context.applicationContext as MinApp
    }
}
