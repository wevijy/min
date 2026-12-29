// SPDX-License-Identifier: Apache-2.0
package org.min.android

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.SharedPreferences
import android.content.pm.ApplicationInfo
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import androidx.annotation.VisibleForTesting
import androidx.core.content.ContextCompat
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.di.AppContainer
import org.min.android.diag.CounterTotals
import org.min.android.diag.CrashLog
import org.min.android.diag.DiagExits
import org.min.android.diag.DiagJournal
import org.min.android.diag.StandLines
import org.min.android.nfc.MinCardHolder
import org.min.android.node.NodeConfig
import org.min.android.node.RelayConditions
import org.min.android.recovery.RecoverySession
import org.min.android.security.AppLockVault
import org.min.android.security.DekHold
import org.min.android.security.IdentityDek
import org.min.android.security.SensitiveClipboard
import org.min.android.security.sealedContactPrefs
import org.min.android.service.ApkInstall
import org.min.android.service.ConscryptTlsConnector
import org.min.android.service.DekUnlocks
import org.min.android.service.MinService
import org.min.android.service.NodeRepository
import org.min.android.service.NotificationContent
import org.min.android.service.OutgoingCopy
import org.min.android.service.PlatformInstallSessions
import org.min.android.service.PowerReading
import org.min.android.service.PowerStateReader
import org.min.android.service.TempFiles
import org.min.android.service.startedUnlessRefused
import org.min.android.store.ContactPhotoStore
import org.min.android.store.ContactPrefs
import org.min.android.store.FileLimitsStore
import org.min.android.store.InterfaceStore
import org.min.android.store.ProfilePhotoStore
import org.min.android.store.ProfileStore
import org.min.android.ui.applock.ExternalResultHold
import org.min.android.ui.backup.BackupSaveWatch
import org.min.android.uri.CardFile
import timber.log.Timber
import uniffi.min_ffi.FfiException
import uniffi.min_ffi.NodeApi
import uniffi.min_ffi.installPlatformTls

/**
 * Application + interim DI-holder (Phase 4c, pre-Service).
 *
 * `nodeApi` — app-scoped singleton (lifetime = process). NOT closed
 * (`.use{}`) on purpose: the tokio runtime inside lives for the whole app run;
 * ownership moves to MinService in Phase 4d. SharedPreferences `min_prefs`
 * stores the onboarding flag and the name of the active identity.
 */
class MinApp : Application() {

    override fun onCreate() {
        super.onCreate()
        // PROD-OBS-CRASH: the global uncaught handler FIRST — otherwise Kotlin crashes in
        // release (where logcat is silent) cannot be diagnosed. It records the crash
        // in the bug-report journal, shared from "About the app".
        CrashLog.install(this)
        // logcat only in the debug build: release (isDebuggable=false) does NOT plant
        // a DebugTree → zero logs in logcat (privacy: no secrets in prod).
        if (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0) {
            Timber.plant(Timber.DebugTree())
        }
        // TASK-361: the bug-report journal, in every build. Keystore + file
        // I/O: off the main thread. TASK-464 bug 3: its tree is planted now,
        // and lines logged before the start wait for it.
        DiagJournal.plant()
        // TASK-821 K4: which build this process runs, once per process start.
        StandLines.appStart()
        sec9Scope.launch(Dispatchers.IO) {
            runCatching { DiagJournal.start(this@MinApp, prefs) }
                .onFailure { Timber.w(it, "diag journal start failed") }
            // TASK-464: how the previous processes ended (a background kill
            // leaves no line of its own).
            runCatching { DiagExits.note(this@MinApp, prefs) }
        }
        // TASK-928: a contact card handed to another app some time ago.
        sec9Scope.launch(Dispatchers.IO) {
            runCatching { CardFile.sweep(cacheDir, System.currentTimeMillis()) }
                .onFailure { Timber.w(it, "card file sweep failed") }
        }
        // TASK-713: stripped photo copies left by a process that died mid-seal.
        sec9Scope.launch(Dispatchers.IO) {
            runCatching { OutgoingCopy.sweep(java.io.File(cacheDir, OutgoingCopy.DIR)) }
                .onSuccess { if (it > 0) Timber.i("outgoing copies swept: %d", it) }
                .onFailure { Timber.w(it, "outgoing copies sweep failed") }
        }
        // MSGR-APPLOCK A4: relock when the WHOLE process has gone to the background.
        // ProcessLifecycleOwner.ON_STOP fires only on a real
        // backgrounding (task switcher/home), NOT on a transient
        // Activity transition (photo/file picker, QR scanner, intent
        // result) — otherwise every attach under lock would lose its result
        // (advisor critical fix vs the naive MainActivity.onStop).
        // TASK-567: a system picker is another app, and it DOES background the
        // process (measured, API 35); [externalResultHold] defers that relock.
        ProcessLifecycleOwner.get().lifecycle.addObserver(
            object : DefaultLifecycleObserver {
                // TASK-567: the deferred relock of a picker's backgrounding.
                private var deferred: Runnable? = null
                private var deadline = 0L
                private val screenOff = object : BroadcastReceiver() {
                    override fun onReceive(context: Context, intent: Intent) {
                        deferred?.run()
                    }
                }

                private fun cancelDeferred() {
                    if (deferred == null) return
                    relockHandler.removeCallbacks(deferred!!)
                    runCatching { unregisterReceiver(screenOff) }
                    deferred = null
                    deadline = 0L
                }

                override fun onStart(owner: LifecycleOwner) {
                    val held = deferred != null
                    // The timer may not have run (the process slept): the clock decides.
                    val late = held && SystemClock.elapsedRealtime() >= deadline
                    cancelDeferred()
                    if (late) {
                        onStop(owner)
                    } else if (held && AppContainer.unlocked.value) {
                        // Back from the picker in time: the session, still
                        // unlocked, gets back the key its backgrounding zeroed.
                        IdentityDek.load(this@MinApp)?.let(::unlockNodeDekAsync)
                    }
                }

                override fun onStop(owner: LifecycleOwner) {
                    // TASK-567: the backgrounding a picker Min opened causes
                    // defers only the PIN screen, so the result reaches the
                    // screen that waits for it. The keys and the NFC card go
                    // at once ([MainActivity.onStart] gives the key back to an
                    // unlocked session); the PIN screen comes after the grace,
                    // when the screen turns off, or at a late return.
                    if (externalResultHold.takeAtStop(SystemClock.elapsedRealtime())) {
                        MinCardHolder.disarm()
                        dekHold.lockOrDefer()
                        val later = Runnable {
                            cancelDeferred()
                            onStop(owner)
                        }
                        deferred = later
                        deadline = SystemClock.elapsedRealtime() + ExternalResultHold.PICKER_RELOCK_GRACE_MS
                        relockHandler.postDelayed(later, ExternalResultHold.PICKER_RELOCK_GRACE_MS)
                        ContextCompat.registerReceiver(
                            this@MinApp,
                            screenOff,
                            IntentFilter(Intent.ACTION_SCREEN_OFF),
                            ContextCompat.RECEIVER_NOT_EXPORTED,
                        )
                        return
                    }
                    AppContainer.lock()
                    // `NFC-CARD-ARMED-SURVIVES-BACKGROUNDING-AND-APPLOCK`:
                    // the business-card holder was process-global, and was cleared only by
                    // destroying the NFC screen's composition. The app could sit behind the
                    // PIN gate while still handing the card to a hidden
                    // reader, linking the address to physical presence
                    // (doc block of `MinCardHolder`). The process going to the background is
                    // the same moment as relock, so the clearing goes here too.
                    MinCardHolder.disarm()
                    // SEC-9: ALWAYS call lockDek on backgrounding — it zeroes the
                    // heap copy of the DEK in Rust and signals the live node_loop to zero
                    // Store.dek (the reactive path will then get Err(Locked) and
                    // warn+drop instead of silent plaintext-on-disk). Fire-and-forget:
                    // the zeroing Mutex is sync; the command send waits for room in a
                    // full queue rather than drop the lock (TASK-503), off the main thread. No
                    // FFI errors are silenced here — the zeroing has already happened (or no-op
                    // if nodeApi was never instantiated).
                    // TASK-420 (b): the one exception — an APK being written into the
                    // installer holds the key until the write ends (time-limited, [DekHold]).
                    dekHold.lockOrDefer()
                    // TASK-415 security review: behind the app lock nothing of a
                    // voice stays decrypted in the process while the DEK is locked.
                    // Without the lock a clip keeps playing in the background.
                    val locked = AppLockVault.real(prefs).isEnabled()
                    if (locked) {
                        purgeVoice()
                        // TASK-572 security review: so do the drafts' texts.
                        org.min.android.ui.draft.DirectDrafts.clear()
                    }
                    // The same for the open picture and video; without the lock the video pauses.
                    backgroundMedia(locked)
                }
            },
        )
        // `VOICE-NOTE-PLAINTEXT-SURVIVES-IN-CACHE`: the player no longer writes the body
        // to disk, but already installed copies still have files from earlier
        // sessions in the cache — they must be deleted once, otherwise the fix does not touch those
        // where
        // the defect has already fired.
        val startedMs = System.currentTimeMillis()
        sec9Scope.launch { runCatching { TempFiles.sweepVoice(cacheDir, startedMs) } }
        // `config.toml` is rewritten from the prefs at every start.
        NodeConfig.write(filesDir, relayForwarding)
        // FGS only when there is something to run: before onboarding / without an identity the node
        // does not exist — we do not show an idle notification or create a Service for nothing.
        // After onboarding the Service is started by MainActivity.onOnboardingComplete().
        // TASK-428: "Stop" in the notification holds until Min is opened
        // ([MainActivity.onStart] starts the node, whatever started the process).
        if (canRunNode() && !nodeStoppedByUser) startedUnlessRefused(::startNodeService)
    }

    /** TASK-567: the picker Min opened for a result, see [ExternalResultHold]. */
    val externalResultHold = ExternalResultHold()

    /** TASK-567: the backup save picker followed past the lock, see [BackupSaveWatch]. */
    val backupSaveWatch = BackupSaveWatch()
    private val relockHandler = Handler(Looper.getMainLooper())

    /** META-1: sealing view of [prefs] for the [SEALED_PREF_KEYS] scalars. */
    private val scalarPrefs: ContactPrefs by lazy {
        sealedContactPrefs(prefs)
    }

    /** TASK-875: the counters "About" shows, kept across restarts. */
    val counterTotals = CounterTotals({ scalarPrefs.getString(KEY_COUNTERS) }, { putSealed(KEY_COUNTERS, it) })

    private fun putSealed(key: String, value: String?) {
        if (value == null) scalarPrefs.remove(key) else scalarPrefs.putString(key, value)
    }

    /**
     * A single predicate "the node can run": onboarding passed AND there is an active
     * identity. Used BOTH in [onCreate] (FGS start) AND in
     * MainActivity.onStart (bind) — a mismatch of the gates could give a bind without an
     * upstream startForegroundService → FGS exception on API 31+.
     */
    fun canRunNode(): Boolean =
        isOnboarded && activeIdentity != null && !requiresPassphrase

    /**
     * Persistent foreground Service — mesh delivery is not interrupted when the
     * UI is closed (blueprint decision 8). Idempotent. The Service calls startForeground itself.
     */
    fun startNodeService() {
        if (nodeStoppedByUser) nodeStoppedByUser = false
        ContextCompat.startForegroundService(this, Intent(this, MinService::class.java))
    }

    /**
     * TASK-428: the user pressed "Stop" in the service notification and has
     * not opened Min since. Set by [MinService], cleared by [startNodeService].
     */
    var nodeStoppedByUser: Boolean
        get() = prefs.getBoolean(KEY_NODE_STOPPED, false)
        set(value) = prefs.edit().putBoolean(KEY_NODE_STOPPED, value).apply()

    // SEC-1 (Slice 3): device DEK from an AndroidKeyStore-wrapped key →
    // Rust seals <name>.identity at rest; a plaintext file is refused
    // on load (Rust read_identity).
    //
    // IDEXPORT #1: resettable holder (NOT `by lazy` — it cannot be reset).
    // logout → [resetNode] drops the last Kotlin reference: after
    // the Service's teardown the Arc<NodeApi> refcount→0 → Rust `Drop` zeroes
    // the DEK and stops the tokio runtime (best-effort in-memory wipe; the real
    // B2 boundary is the disk wipe of `sec1_dek_*`). Call sites `app.nodeApi`
    // are unchanged (property syntax kept) — zero ripple.
    @Volatile
    private var _nodeApi: NodeApi? = null
    private val nodeApiLock = Any()

    val nodeApi: NodeApi
        get() = _nodeApi ?: synchronized(nodeApiLock) {
            _nodeApi ?: run {
                // KEY-MATERIAL-NOT-ZEROED-ON-KOTLIN-SIDE: the NodeApi constructor is
                // a synchronous FFI call (not suspend), Rust takes its own copy of the
                // bytes before returning ⇒ it is safe to zero them right away.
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
     * `FFI-CALLS-SCATTERED-INTO-UI`: a facade for the UI layer (ViewModels, Compose
     * screens) — they hold a reference to this, not to [nodeApi] directly. The service
     * layer (`BleRadioManager`, `MinService`, `BleChallengeStateMachine`)
     * stays on [nodeApi] — this is another architectural seam, which the finding
     * did not touch. A stateless wrapper around the live [nodeApi] — respects
     * [resetNode] without a separate invalidator.
     */
    val nodeRepository: NodeRepository
        get() = NodeRepository(nodeApi)

    /**
     * TASK-306 B F4: stop the node loop, if one runs, and return once it has
     * ended (`NodeApi.stop` awaits the loop). Creates no NodeApi.
     */
    suspend fun stopRunningNode() {
        val api = _nodeApi ?: return
        runCatching { api.stop() }.onFailure {
            if (it !is FfiException.NotRunning) Timber.w(it, "node stop before restore failed")
        }
    }

    /**
     * TASK-730: a test puts a node handle of its own (a [NodeApi] made over
     * `NoHandle`) where the native one would be created.
     */
    @VisibleForTesting
    internal fun installNodeApi(api: NodeApi) {
        synchronized(nodeApiLock) { _nodeApi = api }
    }

    /** Reset the holder (logout). The next access creates a fresh NodeApi. */
    fun resetNode() {
        synchronized(nodeApiLock) { _nodeApi = null }
        counterTotals.clear()
        // TASK-548: a model read still waiting for the old key gives up.
        dekUnlocks.reset()
        // Logout, restore and its rollback all pass here: the voice of the
        // account that is gone must not keep playing or stay measured.
        purgeVoice()
        purgeMedia()
        // TASK-445: a shared picture's URI serves bytes of the old account.
        org.min.android.media.FileProxyProvider.forgetAll()
        // TASK-581/619 security review: so do the open requests; restore
        // writes the identity pointer past the [activeIdentity] setter.
        AppContainer.requests.reset()
        AppContainer.peerClocks.reset()
        // TASK-672: so do the spots the old account's chats were left at.
        AppContainer.feedPositions.clear()
        // TASK-572 security review: and the drafts of the account that is gone.
        org.min.android.ui.draft.DirectDrafts.clear()
    }

    /**
     * SEC-9: application-scoped coroutine for fire-and-forget FFI calls
     * APPLOCK lock/unlock. SupervisorJob — the failure of one does not take down the others;
     * Dispatchers.Default — no UI blocking (the Mutex is fast; the lock and
     * unlock sends wait for room in a full command queue).
     */
    private val sec9Scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    /**
     * SEC-9: zero the DEK heap copy and lock the live Store. Called
     * from ProcessLifecycleOwner ON_STOP (entire process backgrounded) and from the
     * `resetNode()` flow on logout. No-op if NodeApi was not instantiated.
     */
    fun lockNodeDekAsync() {
        val api = _nodeApi ?: return
        sec9Scope.launch {
            runCatching { api.lockDek() }.onFailure { Timber.w(it, "lockDek failed") }
        }
    }

    /**
     * TASK-500: a screen of Min has started and the process has not gone to the
     * background since. `false` in a process the system restarted with no
     * screen (`START_STICKY`, the NFC card service): there `ON_STOP` never comes.
     */
    val inForeground: Boolean
        get() = ProcessLifecycleOwner.get().lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)

    /** TASK-420 (b): defers [lockNodeDekAsync] while an APK is written into the installer. */
    val dekHold: DekHold by lazy { DekHold(sec9Scope) { lockNodeDekAsync() } }

    /** The last [unlockNodeDekAsync]; a reader right after a return to the foreground waits for it. */
    @Volatile
    private var dekUnlock: Job? = null

    /**
     * TASK-548: the finished unlocks, which a model read that met a locked
     * key waits for. Joining [dekUnlock] returned at once while the app-lock
     * gate still waited for the PIN: no unlock had been launched yet.
     */
    internal val dekUnlocks = DekUnlocks()

    /**
     * TASK-736: wall clock of the last [unlockNodeDekAsync] call, taken before
     * the node unlocks. A message received before it was spooled under the
     * locked key and already announced; the unlock's drain replays it.
     */
    @Volatile
    var dekUnlockedAtMs: Long = 0L
        private set

    /**
     * TASK-447: work a tap starts that must outlive the screen it was made
     * on — a copy into Downloads. Main by default; the work hops to IO itself.
     */
    val exportScope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    /** TASK-420 (b): a received APK is installed by Min itself. */
    val apkInstall: ApkInstall by lazy {
        ApkInstall(
            scope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
            canInstall = { packageManager.canRequestPackageInstalls() },
            sessions = PlatformInstallSessions(this),
            read = { file, offset, len ->
                nodeRepository.fileRead(file.identity, file.fileIdHex, offset.toULong(), len.toULong())
            },
            hold = dekHold,
            awaitUnlock = { dekUnlock?.join() },
        )
    }

    /**
     * SEC-9: restore the DEK heap copy and unlock the live Store.
     * Called from LockGate `onUnlocked` after a successful PIN/biometric.
     * The caller (UI) passes the DEK as bytes (from [IdentityDek.load]).
     */
    fun unlockNodeDekAsync(dek: ByteArray) {
        val api = _nodeApi
        if (api == null) {
            // KEY-MATERIAL-NOT-ZEROED-ON-KOTLIN-SIDE: not consumed — do not
            // leave it on the heap until GC.
            dek.fill(0)
            return
        }
        // TASK-420 (b): the UI is back, so a lock owed to the background is void.
        dekHold.onUnlocked()
        dekUnlockedAtMs = System.currentTimeMillis()
        dekUnlock = sec9Scope.launch {
            // KEY-MATERIAL-NOT-ZEROED-ON-KOTLIN-SIDE: a single zeroing point
            // for ALL callers (MainActivity ×2, RecoveryGateScreen) — the call
            // itself is not suspend (only launch), so zeroing at the call site would race
            // with this coroutine; unlockDek is a suspend fun
            // (the generated UniFFI binding), and the coroutine waits for its real
            // completion before the finally.
            try {
                runCatching { api.unlockDek(dek) }.onFailure { Timber.w(it, "unlockDek failed") }
            } finally {
                dek.fill(0)
            }
            // TASK-548: after the call, whatever it answered: a reader that
            // still meets a locked key waits for the next unlock again.
            dekUnlocks.unlocked()
        }
    }

    /** IDEXPORT #1 recovery session (StateFlow + atomic transitions). */
    val recoverySession: RecoverySession by lazy {
        RecoverySession.real(prefs) { blobB64, password ->
            withContext(Dispatchers.IO) {
                runCatching {
                    val blob = android.util.Base64.decode(blobB64, android.util.Base64.NO_WRAP)
                    nodeRepository.recoveryUnwrapDek(blob, password).fill(0)
                }
                    // TASK-697: a newer Min's blob is not a wrong password;
                    // `recoveryStep` says "update Min".
                    .onFailure { if (org.min.android.service.needsNewerApp(it)) throw it }
                    .isSuccess
            }
        }
    }

    /** IFACE-BACKING: persistent UI settings of the "Interface" screen. */
    val interfaceStore: InterfaceStore by lazy { InterfaceStore(prefs) }

    /**
     * TASK-415: the one voice player of the process — it outlives rotation and
     * every screen, so a clip keeps playing outside its chat. Nothing is
     * decoded until the first clip ([org.min.android.media.ExoVoiceEngine]).
     */
    private val voicePlaybackLazy = lazy {
        val scope = kotlinx.coroutines.MainScope()
        org.min.android.media.VoicePlayback(
            engineFactory = { org.min.android.media.ExoVoiceEngine(this) },
            scope = scope,
            // TASK-662: the voice speed says nothing about any clip — a plain preference.
            initialSpeed = prefs.getFloat(KEY_VOICE_SPEED, org.min.android.media.PlaybackSpeeds.NORMAL),
            saveSpeed = { prefs.edit().putFloat(KEY_VOICE_SPEED, it).apply() },
        ).also { playback ->
            // TASK-665: a voice that begins brings up its media session (shade,
            // lock screen); the service takes itself down when the voice is gone.
            scope.launch {
                playback.now.map { it?.key }.distinctUntilChanged().collect { key ->
                    if (key != null) org.min.android.media.VoicePlaybackService.start(this@MinApp)
                }
            }
        }
    }
    val voicePlayback: org.min.android.media.VoicePlayback by voicePlaybackLazy

    /**
     * TASK-415: the open full-screen picture and the open video. Their
     * decrypted pixels and the video's player live here, not in the
     * composition, so the lock and logout can drop them while the Activity
     * is stopped and does not recompose.
     */
    private val mediaViewerLazy = lazy {
        org.min.android.media.MediaViewer(
            scope = kotlinx.coroutines.MainScope(),
            decode = { bytes ->
                withContext(Dispatchers.Default) {
                    runCatching { org.min.android.media.AnimatedImage.decodeForViewer(bytes) }
                        .onFailure { Timber.w(it, "viewer decode failed") }
                        .getOrNull()
                }
            },
            pauseVoice = { if (voicePlaybackLazy.isInitialized()) voicePlayback.pause() },
            videoFactory = { video, start -> org.min.android.media.ExoVideoHandle(this, video, start) },
        )
    }
    val mediaViewer: org.min.android.media.MediaViewer by mediaViewerLazy

    /** Logout, restore and its rollback: nothing of the old account stays open. */
    private fun purgeMedia() = onMain {
        org.min.android.media.LocalVideoPreviews.clear()
        if (mediaViewerLazy.isInitialized()) mediaViewer.purge()
    }

    /** The process went to the background: behind the lock the viewer is purged. */
    private fun backgroundMedia(locked: Boolean) =
        onMain { if (mediaViewerLazy.isInitialized()) mediaViewer.background(locked) }

    private fun onMain(block: () -> Unit) {
        if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
            block()
        } else {
            ContextCompat.getMainExecutor(this).execute(block)
        }
    }

    /**
     * TASK-415 security review: stop the voice, release the engine with its
     * clip bytes and forget every measure. The player lives on the main
     * thread, so a call from elsewhere is posted there.
     */
    private fun purgeVoice() {
        org.min.android.media.VoiceInfos.clear()
        if (!voicePlaybackLazy.isInitialized()) return
        if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
            voicePlayback.purge()
        } else {
            ContextCompat.getMainExecutor(this).execute { voicePlayback.purge() }
        }
    }

    /**
     * TASK-858: where [fileLimitsStore] takes its defaults; a JVM test has
     * no native core and sets them before the first read.
     */
    @VisibleForTesting
    internal var fileLimitDefaults: () -> uniffi.min_ffi.FileLimits = { uniffi.min_ffi.fileLimitsDefault() }

    /** TASK-334: the device's file limits; defaults are the node's own. */
    val fileLimitsStore: FileLimitsStore by lazy {
        FileLimitsStore(prefs, fileLimitDefaults())
    }

    /** B2: after logout the node does NOT start until the recovery password is entered. */
    val requiresPassphrase: Boolean
        get() = prefs.getBoolean(RecoverySession.KEY_REQUIRES_PASSPHRASE, false)

    val prefs: SharedPreferences by lazy {
        // TASK-750: a key renamed since an earlier version keeps its value.
        getSharedPreferences(PREFS, Context.MODE_PRIVATE).also(::migrateRenamedKeys)
    }

    var isOnboarded: Boolean
        get() = prefs.getBoolean(KEY_ONBOARDED, false)
        set(value) = prefs.edit().putBoolean(KEY_ONBOARDED, value).apply()

    var activeIdentity: String?
        get() = scalarPrefs.getString(KEY_ACTIVE_ID)
        set(value) {
            // TASK-581/619 security review: the open requests are the
            // active identity's; another one starts from its own store.
            if (value != activeIdentity) {
                AppContainer.requests.reset()
                AppContainer.peerClocks.reset()
                AppContainer.feedPositions.clear()
            }
            putSealed(KEY_ACTIVE_ID, value)
        }

    var lastNodeAddress: String?
        get() = scalarPrefs.getString(KEY_LAST_ADDR)
        set(value) = putSealed(KEY_LAST_ADDR, value)

    /**
     * NET-RENDEZVOUS item 3: the `id` from the `min://node?…` link that is currently
     * associated with [lastNodeAddress] — survives a service restart (START_STICKY
     * null-intent re-delivery, Wi-Fi/BLE toggle) by the same path as [lastNodeAddress]:
     * both are written and read TOGETHER ([MinService] ACTION_SET_TRANSPORT), otherwise
     * when connecting to another node without an `id` the previous one's id would remain here —
     * the fail-closed check would go to the wrong address.
     */
    var lastNodeExpectIdHex: String?
        get() = scalarPrefs.getString(KEY_LAST_NODE_EXPECT_ID)
        set(value) = putSealed(KEY_LAST_NODE_EXPECT_ID, value)

    /**
     * Hex destination hash of the propagation node (Step 4.5 Phase 5). META-1: sealed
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
     * Unit 10: "relay other people's messages" — the node works as a relay
     * for neighbours (`[transport] mode = "on"`, Rust `TransportMode`). Default
     * ON since TASK-579 (decided 2026-12-07: a fresh account helps the network,
     * TASK-570 landed new accounts on no network), and with no full off: "you
     * help the network, and in Settings you can limit it by battery and mobile
     * data". Onboarding says so; [relayConditions] are the limits. An off-state
     * an earlier version stored is not read.
     *
     * Lives in `config.toml` (written at every start), because `node_loop`
     * reads the mode from `Config` at start. The battery and network limits
     * are [relayConditions], applied by the power push
     * (`TRANSPORT-BATTERY-AWARE`, TASK-435) without a node restart.
     */
    val relayForwarding: Boolean get() = true

    /**
     * TASK-435: when relay may run — the battery threshold (TASK-811: the
     * only battery limit), TASK-666 the daily budget over metered data. Not in
     * `config.toml`: they travel with
     * every power push ([setPowerStateAsync]), so a change applies at once,
     * without a node restart.
     */
    var relayConditions: RelayConditions
        get() = RelayConditions(
            minBatteryPercent = RelayConditions.threshold(
                prefs.getInt(KEY_RELAY_MIN_BATTERY, RelayConditions.DEFAULT_THRESHOLD),
            ),
            meteredBudgetMb = RelayConditions.budget(
                prefs.getInt(KEY_RELAY_METERED_BUDGET_MB, RelayConditions.DEFAULT_BUDGET_MB),
            ),
        )
        set(value) {
            prefs.edit()
                .putInt(KEY_RELAY_MIN_BATTERY, value.minBatteryPercent)
                .putInt(KEY_RELAY_METERED_BUDGET_MB, value.meteredBudgetMb)
                .apply()
            pushPowerStateNow()
        }

    /** TASK-666: today's local date, the day the metered budget counts. */
    private fun localDay(): Long = java.time.LocalDate.now().toEpochDay()

    /** TASK-666: today's kept count, as the node last answered. */
    private fun keptMeteredToday(): Long = RelayConditions.meteredSeed(
        prefs.getLong(KEY_RELAY_METERED_DAY, -1L),
        prefs.getLong(KEY_RELAY_METERED_BYTES, 0L),
        localDay(),
    )

    private val _relayMeteredToday by lazy { MutableStateFlow(keptMeteredToday()) }

    /**
     * TASK-666: bytes of other people's traffic relayed over mobile data
     * today, as the node last answered a power push. Seeded from prefs, so
     * Settings shows the count before the node answers.
     */
    val relayMeteredToday: StateFlow<Long> get() = _relayMeteredToday.asStateFlow()

    /**
     * TASK-666: the node's answer to a power push. Kept, so a restarted node
     * counts on from it ([setPowerStateAsync]) instead of from nothing.
     */
    fun noteRelayMeteredToday(day: Long, bytes: Long) {
        prefs.edit()
            .putLong(KEY_RELAY_METERED_DAY, day)
            .putLong(KEY_RELAY_METERED_BYTES, bytes)
            .apply()
        _relayMeteredToday.value = RelayConditions.meteredSeed(day, bytes, localDay())
    }

    /**
     * SCRSEC-2 A (screen policy): the toggle "ask contacts not to screenshot
     * my chats". Default ON (privacy-first). When a chat is opened we send this
     * state to the peer (`min:noss`); its Min sets FLAG_SECURE on its screen.
     * Cooperative — a camera or a third-party client bypasses it (like Telegram
     * secret chats). Not a secret (UI setting) → plain prefs.
     */
    var askNoScreenshot: Boolean
        get() = prefs.getBoolean(KEY_ASK_NOSS, true)
        set(value) = prefs.edit().putBoolean(KEY_ASK_NOSS, value).apply()

    /**
     * TASK-595: seconds a copied message, contact link or recovery phrase
     * stays on the clipboard; one of `SensitiveClipboard.CLEAR_AFTER_CHOICES`.
     */
    var clipboardClearSeconds: Int
        get() = prefs.getInt(KEY_CLIPBOARD_CLEAR_S, SensitiveClipboard.CLEAR_AFTER.seconds.toInt())
        set(value) = prefs.edit().putInt(KEY_CLIPBOARD_CLEAR_S, value).apply()

    /**
     * SCRSEC-2 B (self-block): the toggle "hide MY screen from screenshots and
     * recording" (local FLAG_SECURE, applied by [MainActivity.setScreenSecure]).
     * Default OFF (opt-in) — a separate thing from A: A protects the content from
     * the contact, B is a personal choice not to be screenshotted oneself. New key: the old
     * `screen_security` (global default-ON) is deliberately NOT reused —
     * otherwise the explicit opt-in of old installs would keep blocking itself,
     * which contradicts the goal of SCRSEC-2 (deprecated, the orphaned key is harmless).
     */
    var selfScreenSecurity: Boolean
        get() = prefs.getBoolean(KEY_SELF_SCRSEC, false)
        set(value) = prefs.edit().putBoolean(KEY_SELF_SCRSEC, value).apply()

    /**
     * FT-net4 bug-2/7 (sealed inbound spool): the toggle "Background delivery". Default
     * ON (the right default — the public seal-to-self spool almost strictly dominates
     * "accept loss": the same at-rest strength, without losing background messages).
     * ON ⇒ incoming messages while the app is minimized (DEK locked) accumulate in the sealed
     * spool and arrive on return (drain on unlock); OFF ⇒ the old hard lock
     * (drop, zero in-flight buffer — for maximum paranoia). The source
     * of truth is the Kotlin side; re-push to the node on transport start and on a change
     * of the toggle (the Rust default is also ON, but the re-push keeps OFF across a restart).
     */
    var backgroundDelivery: Boolean
        get() = prefs.getBoolean(KEY_BACKGROUND_DELIVERY, true)
        set(value) = prefs.edit().putBoolean(KEY_BACKGROUND_DELIVERY, value).apply()

    /**
     * FT-net4 bug-2/7: push the current value of the "Background delivery" toggle into the
     * live node. Fire-and-forget, following [lockNodeDekAsync]; NotRunning =
     * best-effort (the node picks it up on the next re-push at transport start).
     */
    fun setBackgroundDeliveryAsync(enabled: Boolean) {
        val api = _nodeApi ?: return
        sec9Scope.launch {
            runCatching { api.setBackgroundDelivery(enabled) }
                .onFailure { Timber.w(it, "setBackgroundDelivery failed") }
        }
    }

    /**
     * MSGR-DELIVERY (SIM-FIND-8): the "Background resend" toggle — a mirror of
     * [backgroundDelivery] for OUTGOING messages. Default ON: the node forwards already
     * encrypted bytes, no device DEK is needed for this, so resending while the app is
     * minimized weakens nothing — and without it a message would wait for
     * the app to be reopened even though the addressee has appeared on the network.
     * OFF ⇒ retries (and the "not delivered" verdict) are deferred until the app is opened.
     */
    var backgroundResend: Boolean
        get() = prefs.getBoolean(KEY_BACKGROUND_RESEND, true)
        set(value) = prefs.edit().putBoolean(KEY_BACKGROUND_RESEND, value).apply()

    /** TASK-334: push [fileLimitsStore] into the live node. */
    fun pushFileLimitsAsync() {
        val api = _nodeApi ?: return
        val limits = fileLimitsStore.limits
        sec9Scope.launch {
            runCatching { api.setFileLimits(limits) }
                .onFailure { Timber.w(it, "setFileLimits failed") }
        }
    }

    /** MSGR-DELIVERY: push [backgroundResend] into the live node. */
    fun setBackgroundResendAsync(enabled: Boolean) {
        val api = _nodeApi ?: return
        sec9Scope.launch {
            runCatching { api.setBackgroundResend(enabled) }
                .onFailure { Timber.w(it, "setBackgroundResend failed") }
        }
    }

    /**
     * `TRANSPORT-BATTERY-AWARE`: push a fresh reading of `BatteryManager` +
     * `ConnectivityManager` into the live node, with the user's
     * [relayConditions] (TASK-435: the gate is per interface — BLE and the
     * local Wi-Fi need the battery condition alone, a TCP node also an
     * unmetered network unless allowed; `min_node::power`). The value source
     * is [org.min.android.service.PowerStateReader], the periodic push is
     * [org.min.android.service.MinService]. Silence on the channel is what
     * makes the reading stale (fail-closed on the Rust side,
     * `config.power.stale_after_mins`), so this push has no "unknown"
     * variant: it carries only fresh readings.
     */
    fun setPowerStateAsync(reading: PowerReading) {
        val api = _nodeApi ?: return
        val conditions = relayConditions.toFfi()
        // TASK-666: the day the budget counts, and what was counted of it.
        val today = localDay()
        val seed = keptMeteredToday()
        sec9Scope.launch {
            runCatching {
                api.setPowerState(
                    reading.charging,
                    reading.batteryPercent.toUByte(),
                    reading.metered,
                    today.toUInt(),
                    seed.toULong(),
                    conditions,
                )
            }.onFailure { Timber.w(it, "setPowerState failed") }
        }
    }

    /** TASK-435: a settings change reaches the gate now, not at the next periodic push. */
    fun pushPowerStateNow() {
        runCatching { PowerStateReader.read(this) }
            .onFailure { Timber.w(it, "PowerStateReader.read failed (settings change)") }
            .getOrNull()
            ?.let(::setPowerStateAsync)
    }

    /**
     * MSGR-DELIVERY: the "Read receipts" toggle. Default ON — parity with
     * Telegram/WhatsApp (decision 2026-07-25; the earlier design brief
     * assumed OFF, and the decision replaces it). OFF ⇒ we do not send
     * read receipts, so the contact does not see ✓✓ on its messages.
     * The gate sits on the send in [org.min.android.service.NodeViewModel];
     * incoming receipts are always accepted (their sender has already decided for itself).
     *
     * TASK-834 (decided 2026-12-18): the one read setting, as in Telegram — OFF
     * also hides the ✓✓ on ours. "Show read receipts" is merged into it
     * ([migrateRenamedKeys]).
     */
    var sendReadReceipts: Boolean
        get() = prefs.getBoolean(KEY_SEND_READ_RECEIPTS, true)
        set(value) = prefs.edit().putBoolean(KEY_SEND_READ_RECEIPTS, value).apply()

    /**
     * TASK-428: what a missed-messages notification says ("Notifications"). Default
     * [NotificationContent.NOTHING] (decision 2026-10-20); an unknown
     * stored value reads as the default.
     */
    var notificationContent: NotificationContent
        // TASK-674: the retired "Name and text" reads as the name ([NotificationContent.fromStored]).
        get() = NotificationContent.fromStored(prefs.getString(KEY_NOTIF_CONTENT, null))
        set(value) = prefs.edit().putString(KEY_NOTIF_CONTENT, value.name).apply()

    /**
     * MSGR-TYPING: the "no-typing" toggle (unit 14). Default ON — parity with
     * read receipts. OFF ⇒ we send no "typing" marker AND
     * do not show the other side's: the toggle is mutual, and this is stated in its label.
     * The decision is taken in [typingMarkerLeaves]/[peerTypingVisible] — and it is
     * measured there too.
     */
    var sendTypingMarkers: Boolean
        get() = prefs.getBoolean(KEY_SEND_TYPING, true)
        set(value) = prefs.edit().putBoolean(KEY_SEND_TYPING, value).apply()

    /**
     * FWD-POLICY (unit 15): "ask contacts not to take my messages out of the chat".
     * Default **OFF**, unlike the screenshot request: this policy TAKES AWAY an action
     * the contact has today ("Save to Saved" on my message), and enabling it silently
     * on someone's behalf is not allowed. It travels to the peer in the same packet as
     * the screenshot policy — on opening the chat and on a toggle flip.
     */
    var askNoForward: Boolean
        get() = prefs.getBoolean(KEY_ASK_NO_FORWARD, false)
        set(value) = prefs.edit().putBoolean(KEY_ASK_NO_FORWARD, value).apply()

    // MSGR-PROFILE: sealed (SEC-1c) ProfileStore for the self status of the active
    // identity — the same "profile.*" namespace as IdentityScreen/NodeViewModel
    // (Keystore AES-256-GCM). Read on the status re-push after the node starts.
    private val profileStore: ProfileStore by lazy {
        ProfileStore(
            sealedContactPrefs(prefs),
        )
    }

    /**
     * MSGR-PROFILE: push the self status into the live node (announce `app_data`).
     * Fire-and-forget (pattern of [setBackgroundDeliveryAsync]); NotRunning =
     * best-effort (the node picks it up on the next [pushProfileStatusAsync] at
     * transport start).
     */
    fun setProfileStatusAsync(status: String) {
        val api = _nodeApi ?: return
        sec9Scope.launch {
            runCatching { api.setProfileStatus(status) }
                .onFailure { Timber.w(it, "setProfileStatus failed") }
        }
    }

    /**
     * MSGR-PROFILE: re-push the saved status of the active identity after
     * the node (re)starts — otherwise the announce after a restart would carry an empty status.
     * No-op if no identity is selected.
     */
    fun pushProfileStatusAsync() {
        val id = activeIdentity ?: return
        setProfileStatusAsync(profileStore.statusText(id) ?: "")
    }

    /**
     * TASK-402: hand the node the full photo of [id] (`null`: removed), when
     * [id] is the identity the node runs. Contacts of a pair are told its
     * version with the profile and pull it themselves. NotRunning =
     * best-effort ([pushProfilePhotoAsync] at the next start). TASK-830:
     * [large] is the photo contacts open full screen, of the same square.
     */
    fun setProfilePhotoAsync(id: String, photo: ByteArray?, large: ByteArray?) {
        if (id != activeIdentity) return
        val api = _nodeApi ?: return
        sec9Scope.launch {
            runCatching { if (photo != null) api.setProfilePhoto(photo, large) else api.clearProfilePhoto() }
                .onFailure { Timber.w(it, "TASK-402: setProfilePhoto failed") }
        }
    }

    /**
     * TASK-402: after the node (re)starts, hand it the active identity's full
     * photo and the versions of [peers]' photos this phone holds, so it
     * pulls none of them again.
     */
    fun pushProfilePhotoAsync(peers: Set<String>) {
        val id = activeIdentity ?: return
        val api = _nodeApi ?: return
        sec9Scope.launch(Dispatchers.IO) {
            val photos = ProfilePhotoStore.of(this@MinApp, profileStore)
            val mine = photos.photo(id)
            if (mine != null) {
                runCatching { api.setProfilePhoto(mine, photos.large(id)) }
                    .onFailure { Timber.w(it, "TASK-402: setProfilePhoto failed") }
            }
            val held = ContactPhotoStore.of(this@MinApp)
            for (peer in peers) {
                val hash = held.hash(peer) ?: continue
                runCatching { api.contactPhotoHeld(peer, hash) }
                    .onFailure { Timber.w(it, "TASK-402: contactPhotoHeld failed") }
            }
        }
    }

    /**
     * MSGR-PROFILE: move the local profile (status/accent/photo) to the new
     * name after `identity_rename` — the [ProfileStore] keys are bound to the name,
     * otherwise the profile "disappears" on rename.
     */
    fun migrateProfile(oldId: String, newId: String) {
        profileStore.migrate(oldId, newId)
        // TASK-402: the full photo is a file named by the profile's tag.
        ProfilePhotoStore.of(this, profileStore).move(oldId, newId)
    }

    /**
     * MSGR-PROFILE (unit 16): the micro-avatar of the active identity — bytes
     * that travel to the peer when the chat is opened (`min:avatar`). `null` — no photo
     * is set. The same source that the profile screen draws.
     */
    fun myAvatarBytes(): ByteArray? = activeIdentity?.let { profileStore.avatarPhoto(it) }

    /**
     * TASK-394: the own avatar as the profile screen draws it — photo, hue override
     * and the colour picked in Account. `null` — no identity selected. TASK-833:
     * with the full and large photos, so a large avatar is not drawn from the
     * micro one. Off the main thread (Keystore).
     */
    fun myAvatar(): org.min.android.store.OwnAvatarLook? = activeIdentity?.let { id ->
        val look = profileStore.ownAvatar(id)
        val photos = ProfilePhotoStore.of(this, profileStore)
        org.min.android.store.OwnAvatarLook(look.photo, look.hueOverride, look.color, photos.photo(id), photos.large(id))
    }

    /**
     * FT-net4 bug-3: the target set of transports (Wi-Fi/BLE toggles) is persisted,
     * so that a START_STICKY service restart (null-intent) and a cold process start
     * can re-arm the transport without a manual tap. The source of truth is
     * the last ACTION_SET_TRANSPORT; the device is NOT persisted (link-local changes,
     * re-derived on reapply).
     */
    var wifiOn: Boolean
        get() = prefs.getBoolean(KEY_WIFI_ON, true)
        set(value) = prefs.edit().putBoolean(KEY_WIFI_ON, value).apply()

    /**
     * TASK-579 (decided 2026-12-07, "as in Bitchat"): Bluetooth is a condition of
     * using Min, not a setting — there is no switch, and an off-state an older
     * version stored is not read. What stops the radio is the system's
     * (permission, adapter), and the Bluetooth gate screen asks to fix it.
     */
    val bleOn: Boolean get() = true

    /**
     * TASK-450: the last answer to the system "turn Bluetooth on?" was "No".
     * The start does not ask again while it holds; a tap on the "Bluetooth is
     * off" row asks anyway and records its own answer here.
     */
    var bluetoothEnableDeclined: Boolean
        get() = prefs.getBoolean(KEY_BT_ENABLE_DECLINED, false)
        set(value) = prefs.edit().putBoolean(KEY_BT_ENABLE_DECLINED, value).apply()

    /**
     * TASK-451: the start's battery-optimization sheet was answered, either
     * way. The start does not offer it again; whether the exemption was
     * granted is read from the system, and the network settings keep a row.
     */
    var batteryAskDeclined: Boolean
        get() = prefs.getBoolean(KEY_BATTERY_ASK_DECLINED, false)
        set(value) = prefs.edit().putBoolean(KEY_BATTERY_ASK_DECLINED, value).apply()

    /**
     * ANDROID-TCP-CLIENT (additive): whether the outgoing TCP client to
     * [lastNodeAddress] is active. INDEPENDENT of [wifiOn]/[bleOn] — all three modes live in
     * one node_loop (`start_combined`), TCP connects ON TOP of the mesh and does not turn
     * it off ("auto-transport when fully enabled"). Persisted so that a
     * START_STICKY service restart (null-intent) re-arms the whole set.
     * The peer address is in [lastNodeAddress] (not duplicated).
     */
    var tcpOn: Boolean
        get() = prefs.getBoolean(KEY_TCP_ON, false)
        set(value) = prefs.edit().putBoolean(KEY_TCP_ON, value).apply()

    /**
     * TASK-690 (decided 2026-12-13, form «Б»): the answer of onboarding's
     * "Nearby only" / "Nearby and over the internet"; null until given.
     * Kept apart from [tcpOn], which mirrors the active nodes and is
     * rewritten by [MinService] on every transport change: the answer is
     * what TASK-659 reads when it brings the built-in nodes. TASK-804 (decided
     * 2026-12-16): onboarding no longer asks it, so it stays null until
     * TASK-659 asks again.
     */
    var internetChosen: Boolean?
        get() = if (prefs.contains(KEY_INTERNET_CHOSEN)) prefs.getBoolean(KEY_INTERNET_CHOSEN, false) else null
        set(value) = prefs.edit().apply {
            if (value == null) remove(KEY_INTERNET_CHOSEN) else putBoolean(KEY_INTERNET_CHOSEN, value)
        }.apply()

    /**
     * NET-REDESIGN: the list of saved connection nodes (host:port). Order
     * = order of addition. The active TCP node (green dot) is the one in
     * [lastNodeAddress] when [tcpOn]. Stored as a newline-separated string
     * (an address does not contain `\n`).
     */
    var nodeAddresses: List<String>
        get() = scalarPrefs.getString(KEY_NODE_ADDRS)
            ?.split('\n')?.filter { it.isNotBlank() }
            ?: emptyList()
        set(value) = putSealed(KEY_NODE_ADDRS, value.joinToString("\n"))

    /**
     * TASK-776: which road of each saved node worked last on each network
     * ([org.min.android.service.NodeRoadMemory]), sealed as [nodeAddresses] is.
     */
    var nodeRoads: String?
        get() = scalarPrefs.getString(KEY_NODE_ROADS)
        set(value) = putSealed(KEY_NODE_ROADS, value)

    /**
     * Saved nodes (entries of [nodeAddresses], as typed) the TCP
     * client holds at once. [tcpOn] is true exactly when this is non-empty;
     * [MinService] writes both.
     */
    var activeNodes: List<String>
        get() = scalarPrefs.getString(KEY_ACTIVE_NODES)
            ?.split('\n')?.filter { it.isNotBlank() }
            ?: emptyList()
        set(value) = putSealed(KEY_ACTIVE_NODES, value.joinToString("\n"))

    companion object {
        const val PREFS = "min_prefs"
        const val KEY_ONBOARDED = "onboarded"
        const val KEY_ACTIVE_ID = "active_identity"
        const val KEY_LAST_ADDR = "last_node_address"
        const val KEY_LAST_NODE_EXPECT_ID = "last_node_expect_id_hex" // NET-RENDEZVOUS item 3
        const val KEY_PROP_NODE = "propagation_node_hex"
        const val KEY_ASK_NOSS = "ask_no_screenshot" // SCRSEC-2 A (default ON)
        const val KEY_CLIPBOARD_CLEAR_S = "clipboard_clear_s" // TASK-595 (default 60)
        const val KEY_SELF_SCRSEC = "self_screen_security" // SCRSEC-2 B (default OFF)
        const val KEY_BACKGROUND_DELIVERY = "background_delivery" // FT-net4 (default ON)
        const val KEY_VOICE_SPEED = "voice_speed" // TASK-662 (default 1x)
        /** TASK-811: "Only while charging" (TASK-435), retired; read once by [migrateRenamedKeys], then removed. */
        const val KEY_RELAY_ONLY_CHARGING_RETIRED = "relay_only_charging"
        const val KEY_RELAY_MIN_BATTERY = "relay_min_battery" // TASK-435 (default 20, TASK-579)
        const val KEY_RELAY_METERED_BUDGET_MB = "relay_metered_budget_mb" // TASK-666 (default 50)
        const val KEY_RELAY_METERED_DAY = "relay_metered_day" // TASK-666: epoch day of the count
        const val KEY_RELAY_METERED_BYTES = "relay_metered_bytes" // TASK-666: the node's last count
        const val KEY_BACKGROUND_RESEND = "background_resend" // MSGR-DELIVERY (default ON)
        const val KEY_SEND_READ_RECEIPTS = "send_read_receipts" // MSGR-DELIVERY (default ON)

        /**
         * TASK-834: "Show read receipts" (`InterfaceStore`, default ON), merged
         * into [KEY_SEND_READ_RECEIPTS]; read once by [migrateRenamedKeys], then removed.
         */
        const val KEY_SHOW_READ_RETIRED = "iface_show_read"
        const val KEY_SEND_TYPING = "send_typing_markers" // MSGR-TYPING (default ON)
        const val KEY_ASK_NO_FORWARD = "ask_no_forward" // FWD-POLICY (default OFF)
        /**
         * TASK-810: the Privacy switch "Remove metadata from photos" (TASK-715,
         * TASK-750), retired — the choice is made on each send of a photo as
         * "File". Not read; [migrateRenamedKeys] removes it.
         */
        const val KEY_STRIP_PHOTO_METADATA = "strip_photo_metadata"

        /** TASK-750: [KEY_STRIP_PHOTO_METADATA]'s key before the rename; retired with it. */
        const val KEY_REMOVE_FILE_LOCATION_OLD = "remove_file_location"

        /**
         * Keys an earlier version stored and this one no longer reads
         * (TASK-750 began it with a rename). TASK-811: a retired key is read
         * once into what replaces it, then goes. TASK-810: a retired key with
         * nothing to replace it just goes. One commit, before anything reads it.
         */
        fun migrateRenamedKeys(prefs: SharedPreferences) {
            val photoSwitch = prefs.contains(KEY_REMOVE_FILE_LOCATION_OLD) || prefs.contains(KEY_STRIP_PHOTO_METADATA)
            val chargingOnly = prefs.contains(KEY_RELAY_ONLY_CHARGING_RETIRED)
            val showRead = prefs.contains(KEY_SHOW_READ_RETIRED)
            if (!photoSwitch && !chargingOnly && !showRead) return
            val edit = prefs.edit()
            // TASK-810 (decided 2026-12-16): the photo switch left Privacy; each send asks.
            if (photoSwitch) edit.remove(KEY_REMOVE_FILE_LOCATION_OLD).remove(KEY_STRIP_PHOTO_METADATA)
            // TASK-811 (decided 2026-12-16): "Only while charging" is gone. Its threshold
            // was unused while it was on, so such a phone takes the default one.
            if (chargingOnly) {
                if (prefs.getBoolean(KEY_RELAY_ONLY_CHARGING_RETIRED, false)) {
                    edit.putInt(KEY_RELAY_MIN_BATTERY, RelayConditions.DEFAULT_THRESHOLD)
                }
                edit.remove(KEY_RELAY_ONLY_CHARGING_RETIRED)
            }
            // TASK-834 (decided 2026-12-18): one read setting. Off in either of
            // the two means the person asked out, so the one left starts off.
            if (showRead) {
                if (!prefs.getBoolean(KEY_SHOW_READ_RETIRED, true)) edit.putBoolean(KEY_SEND_READ_RECEIPTS, false)
                edit.remove(KEY_SHOW_READ_RETIRED)
            }
            edit.commit()
        }
        const val KEY_WIFI_ON = "wifi_on" // FT-net4 bug-3 (default ON, TASK-579)
        const val KEY_BT_ENABLE_DECLINED = "bt_enable_declined" // TASK-450 (default OFF)
        const val KEY_BATTERY_ASK_DECLINED = "battery_ask_declined" // TASK-451 (default OFF)
        const val KEY_TCP_ON = "tcp_on" // ANDROID-TCP-CLIENT (default OFF)
        const val KEY_INTERNET_CHOSEN = "internet_chosen" // TASK-690 (no default: asked at onboarding)
        const val KEY_NODE_ADDRS = "node_addresses" // NET-REDESIGN (newline list)
        const val KEY_NODE_ROADS = "node_roads" // TASK-776 (sealed lines node|network\thost:port)
        const val KEY_COUNTERS = "counter_totals" // TASK-875 (sealed)
        const val KEY_ACTIVE_NODES = "active_nodes" // several active nodes (newline list)
        const val KEY_NODE_STOPPED = "node_stopped_by_user" // TASK-428 (default OFF)
        const val KEY_NOTIF_CONTENT = "notif_content" // TASK-428 (default NOTHING)

        /**
         * TASK-773: the secret [ProfileStore] tags account names with in its
         * key names, sealed. The phone's: it outlives a restore that drops
         * the account's keys, so the profile the restore put in place stays
         * found.
         */
        const val KEY_PROFILE_TAG_SECRET = "profile_tag_secret"

        /**
         * META-1: string prefs sealed at rest by [PrefSealer] — node
         * addresses and the active identity name. Read and written only
         * through [scalarPrefs] or [AppLockVault.sharedStore].
         *
         * TASK-285: and the recovery blob, which a disk image otherwise hands
         * to an offline password search past the Keystore. Its sealing key
         * survives B2-logout: nothing deletes `min_sec1c_prefs_master`, and
         * it needs no user authentication.
         */
        val SEALED_PREF_KEYS = setOf(
            KEY_ACTIVE_ID,
            KEY_LAST_ADDR,
            KEY_LAST_NODE_EXPECT_ID,
            KEY_PROP_NODE,
            KEY_NODE_ADDRS,
            KEY_NODE_ROADS,
            KEY_ACTIVE_NODES,
            KEY_COUNTERS,
            RecoverySession.KEY_RECOVERY_BLOB,
            DiagJournal.KEY_SECRET,
        )
        // MSGR-DELIVERY: the key "relay_nodes" was removed together with the UI section
        // "Relays" (2026-07-25). The orphaned value in prefs is harmless;
        // `propagationNodeHex` and the config.toml backing are intact — the PC nodes
        // are still configured with them.

        fun from(context: Context): MinApp = context.applicationContext as MinApp
    }
}
