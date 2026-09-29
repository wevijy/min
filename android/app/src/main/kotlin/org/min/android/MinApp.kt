// SPDX-License-Identifier: Apache-2.0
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
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.di.AppContainer
import org.min.android.nfc.MinCardHolder
import org.min.android.service.ConscryptTlsConnector
import org.min.android.service.MinService
import org.min.android.service.NodeRepository
import timber.log.Timber
import uniffi.min_ffi.NodeApi
import uniffi.min_ffi.installPlatformTls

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
        // PROD-OBS-CRASH: глобальный uncaught-handler ПЕРВЫМ — Kotlin-краши в
        // release (где Timber молчит) иначе недиагностируемы. Пишет stacktrace
        // в filesDir/logs/crash.log, шарится из «О приложении».
        CrashLog.install(this)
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
                    // `NFC-CARD-ARMED-SURVIVES-BACKGROUNDING-AND-APPLOCK`:
                    // держатель визитки — process-global, а снимался только
                    // разрушением композиции NFC-экрана. Приложение могло
                    // стоять под PIN-гейтом и одновременно отдавать визитку
                    // скрытому ридеру, связывая адрес с физическим присутствием
                    // (докблок `MinCardHolder`). Уход процесса в фон — тот же
                    // момент, что и relock, значит и снятие здесь же.
                    MinCardHolder.disarm()
                    // SEC-9: ВСЕГДА зовём lockDek при backgrounding — обнуляет
                    // heap-копию DEK в Rust + сигналит live node_loop'у обнулить
                    // Store.dek (reactive путь после этого получит Err(Locked) и
                    // warn+drop вместо silent-plaintext-on-disk). Fire-and-forget:
                    // Mutex обнуления sync, command-send sync, обе быстрые. Без
                    // FFI-ошибок здесь молчим — обнуление уже произошло (or no-op
                    // если nodeApi не инстанциирован).
                    lockNodeDekAsync()
                }
            },
        )
        // `VOICE-NOTE-PLAINTEXT-SURVIVES-IN-CACHE`: плеер больше не пишет тело
        // на диск, но у уже установленных копий в кэше лежат файлы прежних
        // сессий — их надо снести один раз, иначе фикс не касается тех, у кого
        // дефект и сработал.
        sec9Scope.launch {
            runCatching {
                cacheDir.listFiles { f -> f.isFile && f.name.startsWith("voice_") }
                    ?.forEach { it.delete() }
            }
        }
        // FGS только когда есть что гонять: до онбординга / без identity узла
        // нет — не показываем idle-нотификацию и не создаём Service впустую.
        // После онбординга Service поднимает MainActivity.onOnboardingComplete().
        migrateSealedPrefs()
        if (canRunNode()) startNodeService()
    }

    /**
     * META-1: seal legacy plaintext of [SEALED_PREF_KEYS] now rather than on
     * the first read of each key — a key nobody reads would otherwise stay
     * open on disk. Also rewrites `config.toml`, which before META-1 carried
     * the delivery node hash (`[propagation] node_dest_hex`).
     */
    private fun migrateSealedPrefs() {
        SEALED_PREF_KEYS.forEach { scalarPrefs.getString(it) }
        NodeConfig.write(filesDir, relayForwarding)
    }

    /** META-1: sealing view of [prefs] for the [SEALED_PREF_KEYS] scalars. */
    private val scalarPrefs: ContactPrefs by lazy {
        SealingContactPrefs(
            object : ContactPrefs {
                override fun getString(key: String): String? = prefs.getString(key, null)
                override fun putString(key: String, value: String) {
                    prefs.edit().putString(key, value).apply()
                }
                override fun remove(key: String) {
                    prefs.edit().remove(key).apply()
                }
            },
            PrefSealer,
        )
    }

    private fun putSealed(key: String, value: String?) {
        if (value == null) scalarPrefs.remove(key) else scalarPrefs.putString(key, value)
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
            _nodeApi ?: run {
                // KEY-MATERIAL-NOT-ZEROED-ON-KOTLIN-SIDE: конструктор NodeApi —
                // синхронный FFI-вызов (не suspend), Rust получает свою копию
                // байт до возврата ⇒ безопасно занулить сразу после.
                val dek = IdentityDek.getOrCreate(this)
                try {
                    NodeApi(filesDir.absolutePath, dek).also {
                        // META-1: the delivery node hash reaches the core here,
                        // before any `start_*`, instead of via `config.toml`.
                        it.setPropagationNodeHex(propagationNodeHex)
                        // `t1` nodes connect through Conscrypt.
                        installPlatformTls(ConscryptTlsConnector())
                        _nodeApi = it
                    }
                } finally {
                    dek.fill(0)
                }
            }
        }

    /**
     * `FFI-CALLS-SCATTERED-INTO-UI`: фасад для UI-слоя (ViewModel'и, Compose-
     * экраны) — они держат ссылку на это, не на [nodeApi] напрямую. Сервисный
     * слой (`BleRadioManager`, `MinService`, `BleChallengeStateMachine`)
     * остаётся на [nodeApi] — это другой архитектурный шов, находка его не
     * касалась. Стейтлес-обёртка вокруг живого [nodeApi] — respect'ит
     * [resetNode] без отдельного инвалидатора.
     */
    val nodeRepository: NodeRepository
        get() = NodeRepository(nodeApi)

    /** Сбросить holder (logout). Следующий доступ создаст свежий NodeApi. */
    fun resetNode() {
        synchronized(nodeApiLock) { _nodeApi = null }
    }

    /**
     * SEC-9: application-scoped coroutine для fire-and-forget FFI вызовов
     * APPLOCK lock/unlock. SupervisorJob — отказ одного не валит остальные;
     * Dispatchers.Default — без UI блокировок (Mutex и try_send быстрые,
     * но без main thread).
     */
    private val sec9Scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    /**
     * SEC-9: обнулить DEK heap-копию и заблокировать живой Store. Вызывается
     * из ProcessLifecycleOwner ON_STOP (entire process backgrounded) и из
     * `resetNode()`-flow при logout. No-op если NodeApi не инстанциирован.
     */
    fun lockNodeDekAsync() {
        val api = _nodeApi ?: return
        sec9Scope.launch {
            runCatching { api.lockDek() }.onFailure { Timber.w(it, "lockDek failed") }
        }
    }

    /**
     * SEC-9: восстановить DEK heap-копию и разблокировать живой Store.
     * Вызывается из LockGate `onUnlocked` после успешного PIN/биометрии.
     * Caller (UI) передаёт DEK байтами (из [IdentityDek.load]).
     */
    fun unlockNodeDekAsync(dek: ByteArray) {
        val api = _nodeApi
        if (api == null) {
            // KEY-MATERIAL-NOT-ZEROED-ON-KOTLIN-SIDE: не потребили — не
            // оставлять в куче до GC.
            dek.fill(0)
            return
        }
        sec9Scope.launch {
            // KEY-MATERIAL-NOT-ZEROED-ON-KOTLIN-SIDE: единая точка зануления
            // для ВСЕХ вызывающих (MainActivity ×2, RecoveryGateScreen) — сам
            // вызов не suspend (только launch), поэтому зануление на
            // call-site гонялось бы с этой корутиной; unlockDek — suspend fun
            // (генерируемый UniFFI-биндинг), и корутина ждёт её реального
            // завершения перед finally.
            try {
                runCatching { api.unlockDek(dek) }.onFailure { Timber.w(it, "unlockDek failed") }
            } finally {
                dek.fill(0)
            }
        }
    }

    /** IDEXPORT #1 recovery-сеанс (StateFlow + атомарные переходы). */
    val recoverySession: RecoverySession by lazy {
        RecoverySession.real(prefs) { blobB64, password ->
            withContext(Dispatchers.IO) {
                runCatching {
                    val blob = android.util.Base64.decode(blobB64, android.util.Base64.NO_WRAP)
                    nodeRepository.recoveryUnwrapDek(blob, password).fill(0)
                }.isSuccess
            }
        }
    }

    /** IFACE-BACKING: персистентные UI-настройки экрана «Интерфейс». */
    val interfaceStore: InterfaceStore by lazy { InterfaceStore(prefs) }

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
        get() = scalarPrefs.getString(KEY_ACTIVE_ID)
        set(value) = putSealed(KEY_ACTIVE_ID, value)

    var lastNodeAddress: String?
        get() = scalarPrefs.getString(KEY_LAST_ADDR)
        set(value) = putSealed(KEY_LAST_ADDR, value)

    /**
     * NET-RENDEZVOUS item 3: `id` из ссылки `min://node?…`, с которым сейчас
     * связан [lastNodeAddress] — переживает рестарт сервиса (START_STICKY
     * null-intent реаплай, тоггл Wi-Fi/BLE) тем же путём, что [lastNodeAddress]:
     * оба пишутся и читаются ВМЕСТЕ ([MinService] ACTION_SET_TRANSPORT), иначе
     * при подключении к другому узлу без `id` здесь остался бы id ПРЕЖНЕГО —
     * fail-closed проверка ушла бы не на тот адрес.
     */
    var lastNodeExpectIdHex: String?
        get() = scalarPrefs.getString(KEY_LAST_NODE_EXPECT_ID)
        set(value) = putSealed(KEY_LAST_NODE_EXPECT_ID, value)

    /**
     * Hex destination-hash propagation-ноды (Шаг 4.5 Phase 5). META-1: sealed
     * in prefs and handed to the core through `set_propagation_node_hex`, not
     * written to `config.toml` — the file sits on disk in the clear. The core
     * applies it on the next `start_*`; blank → propagation off.
     */
    var propagationNodeHex: String?
        get() = scalarPrefs.getString(KEY_PROP_NODE)
        set(value) {
            putSealed(KEY_PROP_NODE, value)
            _nodeApi?.setPropagationNodeHex(value)
        }

    /**
     * Единица 10: «передавать чужие сообщения» — узел работает ретранслятором
     * для соседей (`[transport] mode = "on"`, Rust `TransportMode`). Default
     * OFF: threat-model §Слой 2 не даёт форвардить чужой трафик без явного
     * согласия, и это же экономит батарею.
     *
     * Живёт в `config.toml`, а не в FFI-команде, потому что `node_loop` читает
     * режим из `Config` при старте: сеттер пишет файл, а применение — рестарт
     * узла ([org.min.android.service.NodeViewModel.setTransport] делает
     * bare-stop + `start_combined`, который перечитывает конфиг). Побочный
     * плюс перед рантайм-командой: настройка переживает рестарт сервиса сама,
     * без re-push (ср. [backgroundDelivery]).
     *
     * Состояний ровно два. Строка `mode = "auto"` в конфиге ещё парсится, но
     * с 2026-08-23 это просто псевдоним `on`: вариант enum'а убран, обещанного
     * батарейного условия в коде не было никогда (замер единицы 10). Сама
     * фича заведена отдельно — `TRANSPORT-BATTERY-AWARE`.
     */
    var relayForwarding: Boolean
        get() = prefs.getBoolean(KEY_RELAY_FORWARDING, false)
        set(value) {
            prefs.edit().putBoolean(KEY_RELAY_FORWARDING, value).apply()
            NodeConfig.write(filesDir, value)
        }

    /**
     * SCRSEC-2 A (screen-policy): тоггл «просить собеседников не скринить
     * мои чаты». Default ON (privacy-first). При открытии чата шлём это
     * состояние пиру (`min:noss`); его Min ставит FLAG_SECURE на свой экран.
     * Кооперативно — камера/чужой клиент обходят (как секретные чаты
     * Telegram). Не секрет (UI-настройка) → plain prefs.
     */
    var askNoScreenshot: Boolean
        get() = prefs.getBoolean(KEY_ASK_NOSS, true)
        set(value) = prefs.edit().putBoolean(KEY_ASK_NOSS, value).apply()

    /**
     * SCRSEC-2 B (self-block): тоггл «скрывать МОЙ экран от скриншотов и
     * записи» (локальный FLAG_SECURE, применяется [MainActivity.setScreenSecure]).
     * Default OFF (opt-in) — отдельная от A вещь: A защищает контент от
     * собеседника, B — личный выбор не скринить самому. Новый ключ: прежний
     * `screen_security` (default-ON глобальный) намеренно НЕ переиспользуется —
     * иначе явный opt-in старых установок продолжил бы блокировать сам себя,
     * что противоречит цели SCRSEC-2 (deprecated, осиротевший ключ безвреден).
     */
    var selfScreenSecurity: Boolean
        get() = prefs.getBoolean(KEY_SELF_SCRSEC, false)
        set(value) = prefs.edit().putBoolean(KEY_SELF_SCRSEC, value).apply()

    /**
     * FT-net4 bug-2/7 (sealed inbound spool): тоггл «Доставка в фоне». Default
     * ON (правильный дефолт — публичный seal-to-self spool ≈ строго доминирует
     * «accept loss»: та же at-rest стойкость, без потери фоновых сообщений).
     * ON ⇒ входящее при свёрнутом приложении (DEK залочен) копится в sealed
     * spool и доезжает на возврат (drain на unlock); OFF ⇒ прежний hard-lock
     * (drop, ноль in-flight буфера — для максимальной паранойи). Источник
     * истины Kotlin-стороны; re-push в узел на старте транспорта и при смене
     * тогла (Rust-дефолт тоже ON, но re-push держит OFF через рестарт).
     */
    var backgroundDelivery: Boolean
        get() = prefs.getBoolean(KEY_BACKGROUND_DELIVERY, true)
        set(value) = prefs.edit().putBoolean(KEY_BACKGROUND_DELIVERY, value).apply()

    /**
     * FT-net4 bug-2/7: протолкнуть текущее значение тогла «Доставка в фоне» в
     * живой узел. Fire-and-forget по образцу [lockNodeDekAsync]; NotRunning =
     * best-effort (узел подхватит на следующем re-push при старте транспорта).
     */
    fun setBackgroundDeliveryAsync(enabled: Boolean) {
        val api = _nodeApi ?: return
        sec9Scope.launch {
            runCatching { api.setBackgroundDelivery(enabled) }
                .onFailure { Timber.w(it, "setBackgroundDelivery failed") }
        }
    }

    /**
     * MSGR-DELIVERY (SIM-FIND-8): тоггл «Досылка в фоне» — зеркало
     * [backgroundDelivery] для ИСХОДЯЩИХ. Default ON: узел пересылает уже
     * зашифрованные байты, device-DEK для этого не нужен, поэтому досылка при
     * свёрнутом приложении ничего не ослабляет — а без неё сообщение ждало бы
     * возвращения в приложение, хотя адресат появлялся в сети.
     * OFF ⇒ повторы (и признание «не доставлено») откладываются до открытия.
     */
    var backgroundResend: Boolean
        get() = prefs.getBoolean(KEY_BACKGROUND_RESEND, true)
        set(value) = prefs.edit().putBoolean(KEY_BACKGROUND_RESEND, value).apply()

    /** MSGR-DELIVERY: протолкнуть [backgroundResend] в живой узел. */
    fun setBackgroundResendAsync(enabled: Boolean) {
        val api = _nodeApi ?: return
        sec9Scope.launch {
            runCatching { api.setBackgroundResend(enabled) }
                .onFailure { Timber.w(it, "setBackgroundResend failed") }
        }
    }

    /**
     * `TRANSPORT-BATTERY-AWARE`: протолкнуть свежее чтение `BatteryManager` +
     * `ConnectivityManager` в живой узел (gentle-relay: релеим чужой трафик
     * только при `(charging ∨ battery > 50%) ∧ Wi-Fi`). Нет отдельного prefs-
     * тогла — источник значения [org.min.android.service.PowerStateReader],
     * периодический push — [org.min.android.service.MinService]. Молчание в
     * канале — то, что делает чтение устаревшим (fail-closed по стороне
     * Rust'а, `config.power.stale_after_mins`), поэтому у этого пуша нет
     * варианта «неизвестно»: он несёт только свежие чтения.
     */
    fun setPowerStateAsync(charging: Boolean, batteryPercent: Int, onWifi: Boolean) {
        val api = _nodeApi ?: return
        sec9Scope.launch {
            runCatching { api.setPowerState(charging, batteryPercent.toUByte(), onWifi) }
                .onFailure { Timber.w(it, "setPowerState failed") }
        }
    }

    /**
     * MSGR-DELIVERY: тоггл «Отметки о прочтении». Default ON — паритет с
     * Telegram/WhatsApp (решение 2026-07-25; прежний design-brief
     * предполагал OFF, решение его заменяет). OFF ⇒ мы не отправляем
     * read-receipt'ы, то есть собеседник не видит ✓✓ на своих сообщениях.
     * Гейт стоит на отправке в [org.min.android.service.NodeViewModel];
     * входящие отметки принимаются всегда (их отправитель — уже решил сам).
     */
    var sendReadReceipts: Boolean
        get() = prefs.getBoolean(KEY_SEND_READ_RECEIPTS, true)
        set(value) = prefs.edit().putBoolean(KEY_SEND_READ_RECEIPTS, value).apply()

    /**
     * MSGR-TYPING: тоггл «неписалка» (единица 14). Default ON — паритет с
     * отметками о прочтении. OFF ⇒ мы не отправляем маркер «печатает» И не
     * показываем чужой: тумблер взаимный, и это сказано в его подписи.
     * Решение вынесено в [typingMarkerLeaves]/[peerTypingVisible] — там же
     * оно и измеряется.
     */
    var sendTypingMarkers: Boolean
        get() = prefs.getBoolean(KEY_SEND_TYPING, true)
        set(value) = prefs.edit().putBoolean(KEY_SEND_TYPING, value).apply()

    /**
     * FWD-POLICY (единица 15): «просить собеседников не выносить мои
     * сообщения из чата». Default **OFF**, в отличие от просьбы про
     * скриншоты: эта политика ОТНИМАЕТ у собеседника действие, которое у
     * него сегодня есть («Сохранить в избранное» на моём сообщении), и
     * включать такое за человека молча нельзя. Едет пиру тем же пакетом,
     * что политика скриншотов — на открытии чата и при флипе тогла.
     */
    var askNoForward: Boolean
        get() = prefs.getBoolean(KEY_ASK_NO_FORWARD, false)
        set(value) = prefs.edit().putBoolean(KEY_ASK_NO_FORWARD, value).apply()

    // MSGR-PROFILE: sealed (SEC-1c) ProfileStore для self-статуса активной
    // identity — тот же namespace "profile.*", что IdentityScreen/NodeViewModel
    // (Keystore AES-256-GCM). Читается на re-push статуса после старта узла.
    private val profileStore: ProfileStore by lazy {
        ProfileStore(
            SealingContactPrefs(
                object : ContactPrefs {
                    override fun getString(key: String): String? = prefs.getString(key, null)
                    override fun putString(key: String, value: String) {
                        prefs.edit().putString(key, value).apply()
                    }
                    override fun remove(key: String) {
                        prefs.edit().remove(key).apply()
                    }
                },
                PrefSealer,
            ),
        )
    }

    /**
     * MSGR-PROFILE: протолкнуть self-статус в живой узел (announce `app_data`).
     * Fire-and-forget (образец [setBackgroundDeliveryAsync]); NotRunning =
     * best-effort (узел подхватит на следующем [pushProfileStatusAsync] при
     * старте транспорта).
     */
    fun setProfileStatusAsync(status: String) {
        val api = _nodeApi ?: return
        sec9Scope.launch {
            runCatching { api.setProfileStatus(status) }
                .onFailure { Timber.w(it, "setProfileStatus failed") }
        }
    }

    /**
     * MSGR-PROFILE: re-push сохранённого статуса активной identity после
     * (ре)старта узла — иначе announce после рестарта нёс бы пустой статус.
     * No-op, если identity не выбрана.
     */
    fun pushProfileStatusAsync() {
        val id = activeIdentity ?: return
        setProfileStatusAsync(profileStore.statusText(id) ?: "")
    }

    /**
     * MSGR-PROFILE: перенести локальный профиль (статус/акцент/фото) на новое
     * имя после `identity_rename` — ключи [ProfileStore] привязаны к имени,
     * иначе профиль «пропадает» при переименовании.
     */
    fun migrateProfile(oldId: String, newId: String) {
        profileStore.migrate(oldId, newId)
    }

    /**
     * MSGR-PROFILE (единица 16): микро-аватар активной identity — байты,
     * которые уезжают пиру на открытии чата (`min:avatar`). `null` — фото не
     * задано. Тот же источник, что рисует экран профиля.
     */
    fun myAvatarBytes(): ByteArray? = activeIdentity?.let { profileStore.avatarPhoto(it) }

    /**
     * FT-net4 bug-3: целевой набор транспортов (тогглы Wi-Fi/BLE) персистится,
     * чтобы START_STICKY-рестарт сервиса (null-intent) и cold-start процесса
     * могли пере-армировать транспорт без ручного тапа. Источник истины —
     * последний ACTION_SET_TRANSPORT; device НЕ персистим (link-local меняется,
     * деривим заново при reapply).
     */
    var wifiOn: Boolean
        get() = prefs.getBoolean(KEY_WIFI_ON, false)
        set(value) = prefs.edit().putBoolean(KEY_WIFI_ON, value).apply()

    var bleOn: Boolean
        get() = prefs.getBoolean(KEY_BLE_ON, false)
        set(value) = prefs.edit().putBoolean(KEY_BLE_ON, value).apply()

    /**
     * ANDROID-TCP-CLIENT (additive): активен ли исходящий TCP-клиент к
     * [lastNodeAddress]. НЕЗАВИСИМ от [wifiOn]/[bleOn] — все три режима живут в
     * одном node_loop (`start_combined`), TCP подключается ПОВЕРХ mesh, не гасит
     * его («автотранспорт при полном включении»). Персистится, чтобы
     * START_STICKY-рестарт сервиса (null-intent) пере-армировал весь набор.
     * Адрес пира — в [lastNodeAddress] (не дублируем).
     */
    var tcpOn: Boolean
        get() = prefs.getBoolean(KEY_TCP_ON, false)
        set(value) = prefs.edit().putBoolean(KEY_TCP_ON, value).apply()

    /**
     * NET-REDESIGN: список сохранённых узлов подключения (host:port). Порядок
     * = порядок добавления. Активный TCP-узел (зелёная точка) — тот, что в
     * [lastNodeAddress] при [tcpOn]. Хранится newline-разделённой строкой
     * (адрес не содержит `\n`). Миграция: при пустом ключе сидируем из
     * legacy single [lastNodeAddress], чтобы старые установки не теряли узел.
     */
    var nodeAddresses: List<String>
        get() = scalarPrefs.getString(KEY_NODE_ADDRS)
            ?.split('\n')?.filter { it.isNotBlank() }
            ?: listOfNotNull(lastNodeAddress?.takeIf { it.isNotBlank() })
        set(value) = putSealed(KEY_NODE_ADDRS, value.joinToString("\n"))

    /**
     * Saved nodes (entries of [nodeAddresses], as typed) the TCP
     * client holds at once. [tcpOn] is true exactly when this is non-empty;
     * [MinService] writes both. Migration: with the key absent, an install
     * that ran one node seeds the list from [lastNodeAddress] — the list entry
     * whose endpoint it is, or the bare `host:port` itself.
     */
    var activeNodes: List<String>
        get() = scalarPrefs.getString(KEY_ACTIVE_NODES)
            ?.split('\n')?.filter { it.isNotBlank() }
            ?: legacyActiveNode()
        set(value) = putSealed(KEY_ACTIVE_NODES, value.joinToString("\n"))

    private fun legacyActiveNode(): List<String> {
        val ep = lastNodeAddress?.takeIf { tcpOn && it.isNotBlank() } ?: return emptyList()
        return listOf(nodeAddresses.firstOrNull { nodeEndpointOf(it) == ep } ?: ep)
    }

    companion object {
        const val PREFS = "min_prefs"
        const val KEY_ONBOARDED = "onboarded"
        const val KEY_ACTIVE_ID = "active_identity"
        const val KEY_LAST_ADDR = "last_node_address"
        const val KEY_LAST_NODE_EXPECT_ID = "last_node_expect_id_hex" // NET-RENDEZVOUS item 3
        const val KEY_PROP_NODE = "propagation_node_hex"
        const val KEY_ASK_NOSS = "ask_no_screenshot" // SCRSEC-2 A (default ON)
        const val KEY_SELF_SCRSEC = "self_screen_security" // SCRSEC-2 B (default OFF)
        const val KEY_BACKGROUND_DELIVERY = "background_delivery" // FT-net4 (default ON)
        const val KEY_RELAY_FORWARDING = "relay_forwarding" // единица 10 (default OFF)
        const val KEY_BACKGROUND_RESEND = "background_resend" // MSGR-DELIVERY (default ON)
        const val KEY_SEND_READ_RECEIPTS = "send_read_receipts" // MSGR-DELIVERY (default ON)
        const val KEY_SEND_TYPING = "send_typing_markers" // MSGR-TYPING (default ON)
        const val KEY_ASK_NO_FORWARD = "ask_no_forward" // FWD-POLICY (default OFF)
        const val KEY_WIFI_ON = "wifi_on" // FT-net4 bug-3 (default OFF)
        const val KEY_BLE_ON = "ble_on" // FT-net4 bug-3 (default OFF)
        const val KEY_TCP_ON = "tcp_on" // ANDROID-TCP-CLIENT (default OFF)
        const val KEY_NODE_ADDRS = "node_addresses" // NET-REDESIGN (newline list)
        const val KEY_ACTIVE_NODES = "active_nodes" // several active nodes (newline list)

        /**
         * META-1: string prefs sealed at rest by [PrefSealer] — node
         * addresses and the active identity name. Read and written only
         * through [scalarPrefs] or [AppLockVault.sharedStore].
         */
        val SEALED_PREF_KEYS = setOf(
            KEY_ACTIVE_ID,
            KEY_LAST_ADDR,
            KEY_LAST_NODE_EXPECT_ID,
            KEY_PROP_NODE,
            KEY_NODE_ADDRS,
            KEY_ACTIVE_NODES,
        )
        // MSGR-DELIVERY: ключ "relay_nodes" удалён вместе с UI-секцией
        // «Ретрансляторы» (2026-07-25). Осиротевшее значение в prefs безвредно;
        // `propagationNodeHex` и config.toml-backing целы — ими по-прежнему
        // настраиваются ПК-узлы.

        fun from(context: Context): MinApp = context.applicationContext as MinApp
    }
}
