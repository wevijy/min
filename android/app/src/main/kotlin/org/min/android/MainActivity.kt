// SPDX-License-Identifier: Apache-2.0
package org.min.android

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.content.IntentSender
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import android.os.SystemClock
import android.view.WindowManager
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.VisibleForTesting
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.di.AppContainer
import org.min.android.navigation.GatedApp
import org.min.android.navigation.MinNavGraph
import org.min.android.security.AppLockVault
import org.min.android.security.IdentityDek
import org.min.android.security.ScreenSecurityPolicy
import org.min.android.security.sealedContactPrefs
import org.min.android.service.BlePermissionAnswer
import org.min.android.service.DownloadCopies
import org.min.android.service.MinBinder
import org.min.android.service.MinDownloads
import org.min.android.service.MinService
import org.min.android.service.NodeViewModel
import org.min.android.service.bleBlocker
import org.min.android.service.bluetoothEnableRequest
import org.min.android.service.isBatteryExempt
import org.min.android.service.missingBlePermissions
import org.min.android.service.openBatteryExemptionRequest
import org.min.android.service.shouldAskBluetoothEnableAtStart
import org.min.android.service.shouldOfferBatteryExemption
import org.min.android.store.ContactStore
import org.min.android.store.GroupStore
import org.min.android.ui.applock.LockGateScreen
import org.min.android.ui.backup.BackupSaveWatch
import org.min.android.ui.backup.discardDocument
import org.min.android.ui.components.BatteryExemptionSheet
import org.min.android.ui.components.MinNotices
import org.min.android.ui.gate.BluetoothGateScreen
import org.min.android.ui.gate.rememberBluetoothGateBlocker
import org.min.android.ui.recovery.RecoveryGateScreen
import org.min.android.ui.settings.AppLanguage
import org.min.android.ui.settings.OldCopiesDialog
import org.min.android.ui.theme.BUTTON_NAV_DARK_SCRIM
import org.min.android.ui.theme.BUTTON_NAV_LIGHT_SCRIM
import org.min.android.ui.theme.MinTheme
import org.min.android.ui.theme.SystemBarAppearance
import org.min.android.ui.theme.isButtonNavigation
import org.min.android.ui.theme.resolveAppDark
import org.min.android.ui.theme.systemBarAppearance
import org.min.android.uri.readCardFile
import timber.log.Timber

/**
 * The only Activity. Binds MinService by lifecycle (onStart/onStop) and
 * publishes the binder into [AppContainer]; ViewModels read it reactively.
 * It does not touch NodeApi directly (its owner is the MinApp singleton, decision A).
 */
class MainActivity : FragmentActivity() {

    private var bound = false
    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            AppContainer.setBinder(service as? MinBinder, owner = this)
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            AppContainer.releaseBinder(this)
        }
    }

    // Silent if denied. TASK-395 item a: the BLE request waits for this answer —
    // Android keeps one permission request at a time and cancels a second one.
    private val notifPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { maybeRequestBlePermissions() }

    // Step 6 S4: BLE permissions ([blePermissions]). The grant itself needs no
    // handling: the activity resumes and [restartBleOnceUnblocked] reads it.
    // TASK-450: the answer moves the start on to the Bluetooth question.
    // TASK-579: a refusal for good sends the Bluetooth gate to the settings.
    private val blePermission =
        registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { answer ->
            BlePermissionAnswer.record(answer, ::shouldShowRequestPermissionRationale)
            maybeAskBluetoothEnable()
        }

    // TASK-450: the system "turn Bluetooth on?". A "No" is remembered so the
    // start does not ask on every launch; after "Yes" the service's
    // BluetoothStateReceiver brings the radio up (TASK-395).
    private val bluetoothEnable =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            MinApp.from(this).bluetoothEnableDeclined = result.resultCode != RESULT_OK
            endOfQuestionChain()
        }

    // TASK-690: the onboarding is on screen. Its screen 2 asks the start
    // questions itself, so nothing asks them over it, and the Bluetooth gate
    // does not stand over it either.
    private val onboardingOpen = mutableStateOf(false)

    // TASK-690: screen 2 ran the questions in this activity; what is left of
    // the start is the battery sheet, as before.
    private var askedAtOnboarding = false

    // TASK-690: what screen 2 does once the questions are answered, in the
    // place of the battery sheet.
    private var afterQuestions: (() -> Unit)? = null

    // TASK-456: the BLE grant asked for from the notification's Bluetooth
    // button; as for the Nearby pill, the resume reads the answer.
    private val shadeBlePermission =
        registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {}

    // TASK-451: the start's battery-optimization sheet is on screen.
    private val batterySheet = mutableStateOf(false)

    @VisibleForTesting
    internal val batterySheetShown: Boolean get() = batterySheet.value

    // TASK-748: the old copies in Download/Min offered for removal, once a period.
    private val oldCopies = mutableStateOf<DownloadCopies.Found?>(null)

    /**
     * TASK-450: the questions after the permission chain run on a fresh
     * start only. On a recreate (rotation) the system question opened before
     * is still on screen, and a second one would stack on top of it.
     */
    private var freshStart = false

    // MSGR-APPLOCK A4: vault + reactive "lock enabled". `isEnabled()`
    // is not reactive by itself → we hold a snapshot-state field,
    // updated in onStart() (return from background / after enabling it in
    // Settings → recomposition of the gate).
    private val appLockVault by lazy { AppLockVault.real(MinApp.from(this).prefs) }
    private val lockEnabled = mutableStateOf(false)

    /** TASK-664: the open video in the picture-in-picture window. */
    private val videoPip = org.min.android.ui.chat.VideoPictureInPicture(this)

    // TASK-579: the Bluetooth gate stands only after onboarding. The pref is
    // not reactive; this field recomposes the gate when onboarding completes.
    private val onboarded = mutableStateOf(false)

    // IDEXPORT #1: the same singleton as Settings-logout and RecoveryGate
    // (MinApp.recoverySession). `requires` StateFlow → the gate recomposes
    // right away on logout (foreground, without backgrounding).
    private val recoverySession by lazy { MinApp.from(this).recoverySession }

    // MSGR-NOTIFY N2: deep link from a single-sender notification → straight into the chat.
    // snapshot-state (a warm onNewIntent → recomposition). Extras are
    // stripped from the intent IMMEDIATELY (advisor): otherwise a rotation (Activity
    // recreate, the field is reset to null, but getIntent() is still the old one) would
    // navigate into the chat again. After navigation the nav graph calls
    // onDeepLinkConsumed → null (protection against re-nav on a lock/unlock cycle).
    private val pendingChat = mutableStateOf<Pair<String, String>?>(null)

    /**
     * Read and STRIP the chat extra from the intent. Idempotent: a repeated
     * call after an Activity recreate returns null — the "consumed" state lives in
     * the intent itself, not in a volatile field.
     */
    private fun consumeChatExtra() {
        val i = intent ?: return
        // TASK-565: a group's notification names the group the same way.
        i.getStringExtra(MinService.EXTRA_OPEN_GROUP_ID)?.let { gid ->
            i.removeExtra(MinService.EXTRA_OPEN_GROUP_ID)
            pendingGroup.value = gid to (groupNames.nameFor(gid) ?: gid.take(8))
        }
        val hash = i.getStringExtra(MinService.EXTRA_OPEN_CHAT_HASH) ?: return
        i.removeExtra(MinService.EXTRA_OPEN_CHAT_HASH)
        pendingChat.value = chatDeepLink(hash, contactAliases)
    }

    /** TASK-565: the group a notification tap opens, as (id, name); consumed like [pendingChat]. */
    private val pendingGroup = mutableStateOf<Pair<String, String>?>(null)

    private val groupNames: GroupStore by lazy {
        GroupStore(sealedContactPrefs(getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE)))
    }

    /** TASK-266: the saved aliases, which alone name a chat opened from outside. */
    private val contactAliases: ContactStore by lazy {
        ContactStore(sealedContactPrefs(getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE)))
    }

    // ONBOARD-1: deep link `min://intro?c=...` (a contact-card link) → the exchange
    // screen. Mirrors MSGR-NOTIFY N2 above: snapshot-state + stripping from the intent
    // IMMEDIATELY, not just "whose intent is this" — otherwise an Activity recreate
    // (rotation, lock/unlock) would navigate to the contact-card screen again.
    // This class does not do the full check (format of `c=`, magic, signatures);
    // its only owner is IntroUri.parse → intro_card_import (Rust).
    // Here it only decides "which of the four schemes is this", the same decision as
    // the manifest data filter.
    private val pendingIntroLink = mutableStateOf<String?>(null)

    /** Read and STRIP the intro link from intent.data. Idempotent, as above. */
    private fun consumeIntroLink() {
        val i = intent ?: return
        val uri = i.data ?: return
        // TASK-928: the same card as a file from another app.
        if (i.action == Intent.ACTION_VIEW && uri.scheme == ContentResolver.SCHEME_CONTENT) {
            i.data = null
            lifecycleScope.launch { pendingIntroLink.value = readCardFile(this@MainActivity, uri).orEmpty() }
            return
        }
        if (uri.scheme != "min" || uri.host != "intro") return
        i.data = null
        pendingIntroLink.value = uri.toString()
    }

    // TASK-718: deep link `min://node?…` → Network, the "Add node?" dialog.
    // Consumed the way the intro link is; the full check is NodeUri.parse.
    private val pendingNodeLink = mutableStateOf<String?>(null)

    /** Read and STRIP the node link from intent.data. Idempotent, as above. */
    private fun consumeNodeLink() {
        val i = intent ?: return
        val uri = i.data ?: return
        if (uri.scheme != "min" || uri.host != "node") return
        i.data = null
        pendingNodeLink.value = uri.toString()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        consumeChatExtra()
        consumeIntroLink()
        consumeNodeLink()
        consumeBleFix(ask = true)
    }

    /**
     * TASK-456: the notification's "Bluetooth · not working" without the
     * grant opens Min to ask for it — what a tap on the Nearby pill does.
     * Stripped from the intent at once, as the extras above.
     */
    private fun consumeBleFix(ask: Boolean) {
        val i = intent ?: return
        if (!i.getBooleanExtra(EXTRA_FIX_BLE, false)) return
        i.removeExtra(EXTRA_FIX_BLE)
        val perms = missingBlePermissions(this)
        if (ask && perms.isNotEmpty()) shadeBlePermission.launch(perms.toTypedArray())
    }

    /**
     * TASK-680: edge-to-edge with the icon contrast of [bars] instead of the phone's
     * uiMode. The status bar and the gesture handle keep `SystemBarStyle.auto`, i.e.
     * transparent (on API 29+ = minSdk an `auto` style never uses its scrim arguments).
     * Under 3-button navigation the bar gets our own scrim in the phone's theme, see
     * [SystemBarAppearance.navigationBarScrim].
     */
    private fun applySystemBars(bars: SystemBarAppearance) {
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.auto(Color.TRANSPARENT, Color.TRANSPARENT) {
                !bars.lightStatusBars
            },
            navigationBarStyle = when {
                !bars.navigationBarScrim ->
                    SystemBarStyle.auto(Color.TRANSPARENT, Color.TRANSPARENT) {
                        !bars.lightNavigationBars
                    }
                bars.lightNavigationBars ->
                    SystemBarStyle.light(BUTTON_NAV_LIGHT_SCRIM, BUTTON_NAV_DARK_SCRIM)
                else -> SystemBarStyle.dark(BUTTON_NAV_DARK_SCRIM)
            },
        )
    }

    // TASK-816: below Android 13 the language chosen in Min is laid over the
    // activity here; from 13 the system applies it (`AppLanguage`).
    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(newBase)
        AppLanguage.overrideFor(newBase)?.let(::applyOverrideConfiguration)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // FT-7: edge-to-edge. targetSdk35 forces edge-to-edge; we make the bars
        // transparent EXPLICITLY (otherwise the theme's opaque windowBackground draws a
        // white stripe behind the status bar). The icon contrast here follows the
        // phone's uiMode; TASK-680: setContent re-applies it from the app's own theme
        // ([applySystemBars]), which the Appearance setting can set against the phone.
        enableEdgeToEdge()
        // SCRSEC-2: the base FLAG_SECURE of the window = toggle B (self-block, default
        // OFF). The chat screen adds a per-screen reason (peer-noss) via
        // setScreenSecure(true). Applied before setContent, so that the window is created
        // in the correct state.
        setScreenSecure(false)
        freshStart = savedInstanceState == null
        askedAtOnboarding = savedInstanceState?.getBoolean(KEY_ASKED_AT_ONBOARDING) ?: false
        // TASK-690: recreated over the onboarding (a rotation, the theme): the
        // account exists already, but the questions are still screen 2's.
        onboardingOpen.value = savedInstanceState?.getBoolean(KEY_ONBOARDING_OPEN) ?: false
        // TASK-565: nothing is asked before onboarding — a stock dialog over the
        // first screen, before the person knows what Min is. The questions come
        // when the node first starts ([onOnboardingComplete]), which needs them.
        if (MinApp.from(this).isOnboarded && !onboardingOpen.value) askStartupPermissions()
        lockEnabled.value = appLockVault.isEnabled()
        onboarded.value = MinApp.from(this).isOnboarded
        consumeChatExtra()
        consumeIntroLink()
        consumeNodeLink()
        // A fresh start asks for the BLE grant anyway (above).
        consumeBleFix(ask = false)
        setContent {
            // IFACE-BACKING: theme / accent / message text size from InterfaceStore
            // (snapshot-state) → the whole UI recomposes when the setting changes.
            val iface = MinApp.from(this).interfaceStore
            val phoneDark = isSystemInDarkTheme()
            val useDark = resolveAppDark(iface.themeMode, phoneDark)
            // TASK-680: the bar icons follow the theme the app draws, the 3-button bar
            // the phone's; keyed on the appearance, so a change of the setting or of
            // the navigation mode re-applies it.
            val bars = systemBarAppearance(iface.themeMode, phoneDark, isButtonNavigation())
            DisposableEffect(bars) {
                applySystemBars(bars)
                onDispose {}
            }
            MinTheme(
                useDarkTheme = useDark,
                accentIndex = iface.accentIndex,
                messageTextSp = iface.messageTextSp,
            ) {
                // TASK-415: the app-scoped voice player for every bubble and the bar.
                androidx.compose.runtime.CompositionLocalProvider(
                    org.min.android.ui.chat.LocalVoicePlayback provides MinApp.from(this).voicePlayback,
                    org.min.android.ui.chat.LocalVideoPictureInPicture provides videoPip,
                ) {
                Surface(
                    // FT-7: the Surface fills the whole screen WITHOUT an inset — the brand
                    // background is drawn edge-to-edge (including behind the transparent
                    // status bar, removing the white stripe). safeDrawingPadding
                    // moved to the inner Box → only the content gets the inset
                    // (the bottom navigation-bar inset is kept, it is part of safeDrawing).
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    // TASK-190: the root is the one owner of every inset,
                    // the keyboard included. Under edge-to-edge the window
                    // is not resized for the keyboard (`adjustResize` in the
                    // manifest only stops the system from panning it), so
                    // excluding the IME here left the field under the
                    // keyboard. Screens add no inset of their own: a second
                    // owner is the empty strip of FT-net bug-3.
                    Box(
                        modifier = Modifier.windowInsetsPadding(WindowInsets.safeDrawing),
                    ) {
                    // MSGR-APPLOCK A3/A4: the gate covers the WHOLE UI until the
                    // PIN is entered. `lockEnabled` = the snapshot-state field of the
                    // Activity (updated in onStart → recomposition on return from
                    // background / after enabling it in Settings).
                    // `unlocked` = the session flag (ProcessLifecycleOwner
                    // ON_STOP → AppContainer.lock()).
                    val enabled by lockEnabled
                    val unlocked by AppContainer.unlocked.collectAsState()
                    // IDEXPORT #1: RecoveryGate BEFORE LockGate —
                    // recovery is more fundamental (no DEK → the node does not
                    // work → the PIN is not relevant). onReauthed =
                    // onOnboardingComplete (startNodeService+bindNode:
                    // the same "bring the node up" semantics; the flag is already cleared
                    // completeReauth → canRunNode=true).
                    val requires by recoverySession.requires.collectAsState()
                    // TASK-579: Bluetooth is a condition of using Min ("as in
                    // Bitchat"). Read here, above every gate, so it goes away
                    // by itself when the cause is fixed. It stands after the
                    // PIN: the lock is the security boundary and comes first,
                    // the Bluetooth gate is a condition of working, not of access.
                    val bleGate = rememberBluetoothGateBlocker()
                        ?.takeIf { onboarded.value && MinApp.from(this@MainActivity).isOnboarded && !onboardingOpen.value }
                    // TASK-553: the back stack outlives a gate ([GatedApp]).
                    val gate: (@Composable () -> Unit)? = if (requires) {
                        {
                            RecoveryGateScreen(
                                session = recoverySession,
                                onReauthed = { onOnboardingComplete() },
                            )
                        }
                    } else if (enabled && !unlocked) {
                        {
                            LockGateScreen(
                                vault = appLockVault,
                                onUnlocked = {
                                    AppContainer.setUnlocked(true)
                                    // SEC-9: unlocking the Rust side after a
                                    // successful PIN/biometric — the DEK is taken from the
                                    // Keystore-wrapped blob (IdentityDek is already
                                    // unwrapped once when NodeApi is created; here it is
                                    // loaded again for the FFI). load() returns
                                    // null if sec1_dek_* is empty (legacy / no-DEK install)
                                    // — then the unlock is skipped, and the Store runs in
                                    // legacy passthrough mode (`dek=None,
                                    // locked=false` after lock_dek() above).
                                    IdentityDek.load(this@MainActivity)?.let { dek ->
                                        MinApp.from(this@MainActivity).unlockNodeDekAsync(dek)
                                    }
                                },
                            )
                        }
                    } else if (bleGate != null) {
                        { BluetoothGateScreen(bleGate) }
                    } else {
                        null
                    }
                    GatedApp(gate) { navController ->
                        MinNavGraph(
                            // IDEXPORT #1: read LIVE, NOT a 1× capture
                            // onCreate — gate-toggle (RecoveryGate/
                            // LockGate → MinNavGraph) rebuilds the graph;
                            // a stale `onboarded`=false (the process that did
                            // onboarding) would regress re-auth into
                            // onboarding (a bug found on-device).
                            isOnboarded = MinApp.from(this@MainActivity).isOnboarded,
                            onOnboarded = ::onOnboardingComplete,
                            deepLinkChat = pendingChat.value,
                            onDeepLinkConsumed = { pendingChat.value = null },
                            deepLinkGroup = pendingGroup.value,
                            onDeepLinkGroupConsumed = { pendingGroup.value = null },
                            deepLinkIntro = pendingIntroLink.value,
                            onDeepLinkIntroConsumed = { pendingIntroLink.value = null },
                            deepLinkNode = pendingNodeLink.value,
                            onDeepLinkNodeConsumed = { pendingNodeLink.value = null },
                            navController = navController,
                        )
                        // TASK-451: over the app, not over a gate — a locked Min
                        // shows the sheet once it is unlocked.
                        // TASK-925: and not before there is somebody whose messages
                        // it is about — over the empty first screen it said nothing.
                        val hasContacts = viewModel<NodeViewModel>(viewModelStoreOwner = this@MainActivity)
                            .state.collectAsStateWithLifecycle().value.contacts.isNotEmpty()
                        val batteryAsked = batterySheet.value && hasContacts
                        if (batteryAsked) {
                            BatteryExemptionSheet(
                                onAllow = { answerBatterySheet(allow = true) },
                                onLater = { answerBatterySheet(allow = false) },
                            )
                        }
                        // TASK-748: after the start questions, over the app.
                        oldCopies.value?.takeIf { !batteryAsked }?.let { found ->
                            OldCopiesDialog(
                                found = found,
                                onDelete = { answerOldCopies(found, delete = true) },
                                onKeep = { answerOldCopies(found, delete = false) },
                            )
                        }
                    }
                    // TASK-664: over everything, the video alone while Min is
                    // in the picture-in-picture window; blank behind a gate.
                    org.min.android.ui.chat.PictureInPictureVideo(
                        pip = videoPip,
                        viewer = MinApp.from(this@MainActivity).mediaViewer,
                        locked = requires || (enabled && !unlocked),
                    )
                    }
                }
                }
            }
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        // TASK-690: a rotation between screen 2 and the end of onboarding keeps it.
        outState.putBoolean(KEY_ASKED_AT_ONBOARDING, askedAtOnboarding)
        outState.putBoolean(KEY_ONBOARDING_OPEN, onboardingOpen.value)
    }

    override fun onStart() {
        super.onStart()
        // MSGR-APPLOCK A4: re-read "lock enabled" on every ON_START
        // (return from background / enabled in Settings) → recomposition of the gate.
        // The relock is done by ProcessLifecycleOwner ON_STOP (AppContainer.lock()).
        lockEnabled.value = appLockVault.isEnabled()
        onboarded.value = MinApp.from(this).isOnboarded
        maybeOfferOldCopies()
        // SEC-9 bug-A fix: ON_STOP ALWAYS zeroes the DEK (protection against a memory
        // dump). Restoration (`unlockDek`) was tied ONLY to
        // LockGate.onUnlocked — i.e. it fired only when a PIN was set. Without a
        // PIN (the default) LockGate is not shown → the DEK stayed None →
        // any `read_identity` (start_combined / start_ble transport restart,
        // history load, send) failed with "DEK not provided": both messaging
        // AND discovery broke (the node could not restart the announce).
        // Fix: when app-lock is OFF, restore the DEK right here (the DEK comes from the
        // Android Keystore, no PIN needed). Idempotent (a repeated unlockDek =
        // no-op). If a PIN IS set — we do NOT touch it: LockGate stays the security
        // boundary and itself calls unlockNodeDekAsync after the PIN is entered.
        if (!lockEnabled.value) {
            IdentityDek.load(this)?.let { dek ->
                MinApp.from(this).unlockNodeDekAsync(dek)
            }
        }
        // Before onboarding / without a node identity there is nothing to bind to (the Service
        // is not created, no idle FGS). The same predicate as the FGS start in MinApp.
        // TASK-428: opening Min starts the node, as a cold start does — after "Stop"
        // in the notification a bind alone brought back "Min is running" over a
        // node that never started. A start that finds the node up changes nothing.
        val app = MinApp.from(this)
        if (app.canRunNode()) {
            app.startNodeService()
            bindNode()
        }
    }

    private fun bindNode() {
        if (bound) return
        bindService(Intent(this, MinService::class.java), connection, Context.BIND_AUTO_CREATE)
        bound = true
    }

    /** Called by the nav graph when onboarding completes: bring up and bind the node. */
    fun onOnboardingComplete() {
        onboarded.value = true
        MinApp.from(this).startNodeService()
        bindNode()
        when {
            // TASK-690: screen 2 asked them; the battery sheet ends the start, as before.
            askedAtOnboarding -> maybeOfferBatteryExemption()
            // A restore from onboarding: screen 2 comes next and asks them there.
            onboardingOpen.value -> Unit
            else -> askStartupPermissions()
        }
    }

    /** TASK-690: the onboarding is on screen ([held]) or gone. */
    fun holdStartQuestions(held: Boolean) {
        onboardingOpen.value = held
    }

    /**
     * TASK-690: onboarding's screen 2 — the start questions (notifications,
     * the BLE grant, turning Bluetooth on) without the battery sheet, then
     * [then]. Asked whether or not this is a fresh start: the person pressed
     * the button for them.
     */
    fun askConnectQuestions(then: () -> Unit) {
        askedAtOnboarding = true
        afterQuestions = then
        askStartupPermissions()
    }

    /** The chain's end: screen 2's continuation, or else the battery sheet. */
    private fun endOfQuestionChain() {
        val then = afterQuestions
        if (then != null) {
            afterQuestions = null
            then()
        } else {
            maybeOfferBatteryExemption()
        }
    }

    /** Notifications first, then BLE after its answer (TASK-395 item a). */
    private fun askStartupPermissions() {
        if (!maybeRequestNotifications()) maybeRequestBlePermissions()
    }

    /**
     * IDEXPORT #1 B2-logout teardown (called by RecoverySettingsScreen
     * after `recoverySession.logout()`). The activity owns the bind
     * lifecycle, so stop+unbind happens here: otherwise the bound Service is NOT
     * destroyed by `stopSelf()` (Android keeps a bound service alive),
     * the old `NodeApi` hangs stopped, and on re-auth `startService`
     * does not recreate the instance → the node would not come up. unbind → Service
     * onDestroy → the old `Arc<NodeApi>` refcount→0 → Rust `Drop`
     * (zeroes the DEK + stops the runtime; best-effort, the real B2 boundary
     * is the disk wipe of `sec1_dek_*`, already done atomically in `logout()`).
     * `requires` StateFlow is already true → the UI is in RecoveryGate. On re-auth
     * `onOnboardingComplete()` brings up a FRESH Service+NodeApi.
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
     * IDEXPORT #3-S3 restore teardown (step A). Symmetric to
     * [onRecoveryLogout]: stop+unbind → Service onDestroy → the old
     * `Arc<NodeApi>` (with the OLD device DEK) refcount→0 → Rust `Drop`
     * zeroes the DEK + runtime. Without the unbind the bound Service would survive
     * `stopSelf()` → restore would bring up a new NodeApi on top of the live
     * old one (the old DEK, unreadable for the restored archive). After
     * [BackupRestore] step E the screen calls [onOnboardingComplete] (F):
     * a fresh Service+NodeApi, and `IdentityDek.getOrCreate` returns the
     * backup DEK already saved (step C).
     */
    suspend fun onRestoreTeardown() {
        // TASK-306 B F4: ACTION_STOP stops the node asynchronously; restore
        // stages the files next, so the loop must have ended first.
        MinApp.from(this).stopRunningNode()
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
            AppContainer.releaseBinder(connection)
        }
    }

    /**
     * SCRSEC-2: recompute the window's FLAG_SECURE. `secure = B (self-block pref) ||
     * extraSecure`, where `extraSecure` is the per-screen reason (on the chat screen =
     * the counterpart asked not to be screenshotted, `peerNoScreenshot`). Idempotent,
     * called from onCreate (`false` = base), from the Privacy toggle B and from the
     * ChatScreen DisposableEffect (entering/leaving the chat). Single activity ⇒ one window; the
     * active screen sets the flag; the recents thumbnail is overwritten by the same flag.
     */
    fun setScreenSecure(extraSecure: Boolean) {
        lastExtraSecure = extraSecure
        // `APPLOCK-DOES-NOT-BLANK-RECENTS-SNAPSHOT`: the formula had no lock in it,
        // while the system takes the task snapshot BEFORE the gate. The decision lives in
        // [ScreenSecurityPolicy] (where it is also checked).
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
     * The last reason of the current screen — so that the policy is recomputed without
     * losing it. The lock is switched on without leaving the app, so the formula
     * has to be rebuilt before the task snapshot, not only on entering the screen.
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

    // TASK-395: whether a [bleBlocker] stopped the radio at the last resume.
    private var bleBlockedAtResume = false

    override fun onResume() {
        super.onResume()
        // TASK-567: back from a picker (or it never left): its hold is spent.
        MinApp.from(this).externalResultHold.returned()
        restartBleOnceUnblocked()
    }

    /**
     * TASK-567: every activity started for a result (the launchers of
     * `ActivityResultRegistry` end here) holds off the relock of the
     * backgrounding it causes, so its result is not lost behind the lock.
     */
    @Deprecated("Deprecated in Java")
    @Suppress("DEPRECATION")
    override fun startActivityForResult(intent: Intent, requestCode: Int, options: Bundle?) {
        MinApp.from(this).backupSaveWatch.started(requestCode, intent.action == Intent.ACTION_CREATE_DOCUMENT)
        holdingTheLock { super.startActivityForResult(intent, requestCode, options) }
    }

    /**
     * TASK-567: the PIN screen can replace the backup screen while the save
     * picker is open; the answer then reaches no screen and the picker's file
     * stays empty. The activity outlives the lock: it removes that file, and
     * the next backup screen says the save did not happen ([BackupSaveWatch]).
     */
    @Deprecated("Deprecated in Java")
    @Suppress("DEPRECATION")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        val document = data?.data?.takeIf { resultCode == RESULT_OK }
        if (MinApp.from(this).backupSaveWatch.unclaimed(requestCode, document != null)) {
            Timber.w("backup save answer reached no screen; removing the picker's file")
            discardDocument(contentResolver, document!!)
        }
    }

    @Deprecated("Deprecated in Java")
    @Suppress("DEPRECATION")
    override fun startIntentSenderForResult(
        intent: IntentSender,
        requestCode: Int,
        fillInIntent: Intent?,
        flagsMask: Int,
        flagsValues: Int,
        extraFlags: Int,
        options: Bundle?,
    ) {
        holdingTheLock {
            super.startIntentSenderForResult(intent, requestCode, fillInIntent, flagsMask, flagsValues, extraFlags, options)
        }
    }

    /** TASK-567: a launch that fails holds nothing. */
    private inline fun holdingTheLock(launch: () -> Unit) {
        val hold = MinApp.from(this).externalResultHold
        hold.launched(SystemClock.elapsedRealtime())
        try {
            launch()
        } catch (e: RuntimeException) {
            hold.returned()
            throw e
        }
    }

    /**
     * TASK-395: [BleRadioManager.start] gives up without a grant or with
     * Bluetooth off, and nothing started it again, so the toggle showed "on"
     * over a dead radio. Back from the permission dialog or the system
     * Bluetooth settings with the blocker gone, the transport starts again.
     *
     * TASK-579: back from the system settings (the Bluetooth gate's "Open
     * settings") the activity was stopped, so its bind is new and the binder
     * not yet there; the restart waits for it instead of failing with "Min is
     * still starting" and leaving the radio down.
     */
    private fun restartBleOnceUnblocked() {
        val app = MinApp.from(this)
        val blocked = app.bleOn && bleBlocker(this) != null
        if (bleBlockedAtResume && !blocked && app.bleOn) {
            lifecycleScope.launch {
                AppContainer.binder.first { it != null }
                ViewModelProvider(this@MainActivity)[NodeViewModel::class.java]
                    .transport.setTransport(wifi = app.wifiOn, ble = true)
            }
        }
        bleBlockedAtResume = blocked
    }

    override fun onPause() {
        super.onPause()
        // The system takes the snapshot for "Recents" when the app goes to the background:
        // we recompute the policy here, otherwise an app lock enabled in this same session
        // would only apply from the next launch.
        setScreenSecure(lastExtraSecure)
    }

    // SCRSEC-2 M3: detection of a window screenshot via ScreenCaptureCallback (API 34+).
    private var screenCaptureCb: Activity.ScreenCaptureCallback? = null

    /**
     * SCRSEC-2 M3: listen for screenshots of the current window (API 34+ only). The callback
     * fires ONLY if the window is NOT FLAG_SECURE (otherwise a screenshot is physically
     * impossible) ⇒ this is the fallback path when A=OFF. ChatScreen calls it on entering
     * the chat; `onCapture` sends `min:ss_taken` to the peer. Idempotent (one cb).
     */
    fun startScreenshotDetection(onCapture: () -> Unit) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return
        if (screenCaptureCb != null) return
        val cb = Activity.ScreenCaptureCallback { onCapture() }
        screenCaptureCb = cb
        registerScreenCaptureCallback(mainExecutor, cb)
    }

    /** SCRSEC-2 M3: stop listening for screenshots (leaving the chat). */
    fun stopScreenshotDetection() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return
        screenCaptureCb?.let { unregisterScreenCaptureCallback(it) }
        screenCaptureCb = null
    }

    /**
     * Asks for the notification permission when it is missing; `true` when a
     * question is on screen, and then the BLE request follows its answer
     * (TASK-395 item a).
     */
    private fun maybeRequestNotifications(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return false
        val granted = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.POST_NOTIFICATIONS,
        ) == PackageManager.PERMISSION_GRANTED
        if (granted) return false
        // A repeated prompt (the user had declined) → we explain WHY it is needed: an FGS node
        // cannot work in the background without its own notification.
        if (shouldShowRequestPermissionRationale(Manifest.permission.POST_NOTIFICATIONS)) {
            AlertDialog.Builder(this)
                .setMessage(R.string.perm_notif_rationale)
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
                .setNegativeButton(R.string.cancel) { _, _ -> maybeRequestBlePermissions() }
                .setOnCancelListener { maybeRequestBlePermissions() }
                .show()
        } else {
            notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        return true
    }

    /**
     * Step 6 S4: request the BLE permissions ([blePermissions]: SCAN/ADVERTISE/
     * CONNECT on API 31+, FINE_LOCATION before). TASK-395: the request used to
     * return early below API 31, so on Android 10–11 BLE never came up. A
     * deny leaves [BleRadioManager] off; the Bluetooth row and the Nearby
     * hero say so ([bleBlocker]).
     */
    private fun maybeRequestBlePermissions() {
        val perms = missingBlePermissions(this).toTypedArray()
        if (perms.isEmpty()) {
            maybeAskBluetoothEnable()
            return
        }
        if (perms.any { shouldShowRequestPermissionRationale(it) }) {
            AlertDialog.Builder(this)
                .setMessage(R.string.perm_ble_rationale)
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    blePermission.launch(perms)
                }
                .setNegativeButton(R.string.cancel) { _, _ -> maybeAskBluetoothEnable() }
                .setOnCancelListener { maybeAskBluetoothEnable() }
                .show()
        } else {
            blePermission.launch(perms)
        }
    }

    /**
     * TASK-450: the step after the BLE permissions — with the BLE transport
     * on, the grant in place and Bluetooth off, the system question to turn
     * it on ([shouldAskBluetoothEnableAtStart]). Asked after the permission
     * chain, never on top of it: Android shows one such question at a time.
     */
    private fun maybeAskBluetoothEnable() {
        val app = MinApp.from(this)
        if (!freshStart && afterQuestions == null) return
        if (!shouldAskBluetoothEnableAtStart(app.bleOn, bleBlocker(this), app.bluetoothEnableDeclined)) {
            endOfQuestionChain()
            return
        }
        try {
            bluetoothEnable.launch(bluetoothEnableRequest())
        } catch (e: ActivityNotFoundException) {
            Timber.w(e, "no Bluetooth enable activity")
            endOfQuestionChain()
        }
    }

    /**
     * TASK-451: the last start question — Min's own sheet before the system
     * battery-optimization question ([shouldOfferBatteryExemption]). It comes
     * after the Bluetooth answer, so it never covers a system question, and
     * only once Min is onboarded: before that no node runs in the background.
     * Set here, it is drawn once there is a contact (TASK-925).
     */
    private fun maybeOfferBatteryExemption() {
        val app = MinApp.from(this)
        if (!freshStart || !app.isOnboarded) return
        if (shouldOfferBatteryExemption(isBatteryExempt(this), app.batteryAskDeclined)) batterySheet.value = true
    }

    /**
     * TASK-748: once a period ([DownloadCopies.PERIOD_MS]),
     * the old copies Min left in Download/Min are offered for removal. Read
     * off the main thread; only an onboarded Min asks.
     */
    private fun maybeOfferOldCopies() {
        val app = MinApp.from(this)
        if (!app.isOnboarded || oldCopies.value != null) return
        lifecycleScope.launch {
            val found = withContext(Dispatchers.IO) {
                runCatching {
                    DownloadCopies.offer(
                        MinDownloads.own(contentResolver, packageName),
                        System.currentTimeMillis(),
                        app.prefs.getLong(DownloadCopies.KEY_LAST_OFFERED, 0L),
                    )
                }.onFailure { Timber.w(it, "old copies not read") }.getOrNull()
            }
            oldCopies.value = found
        }
    }

    /** Either answer counts as the offer of this period; "Delete" erases the copies it named. */
    private fun answerOldCopies(found: DownloadCopies.Found, delete: Boolean) {
        val app = MinApp.from(this)
        app.prefs.edit().putLong(DownloadCopies.KEY_LAST_OFFERED, System.currentTimeMillis()).apply()
        oldCopies.value = null
        if (!delete) return
        app.exportScope.launch(Dispatchers.IO) {
            val gone = runCatching { MinDownloads.eraseCopies(contentResolver, found.ids) }
                .onFailure { Timber.w(it, "old copies not erased") }.getOrDefault(0)
            MinNotices.say(
                resources.getQuantityString(R.plurals.download_copies_deleted, gone, gone),
            )
        }
    }

    /** Either answer closes the start sheet for good; "Allow" goes on to the system question. */
    private fun answerBatterySheet(allow: Boolean) {
        MinApp.from(this).batteryAskDeclined = true
        batterySheet.value = false
        if (allow) openBatteryExemptionRequest(this)
    }

    companion object {
        /** TASK-456: ask for the BLE grant ([org.min.android.service.shadeFixIntent]). */
        const val EXTRA_FIX_BLE = "fix_ble"

        private const val KEY_ASKED_AT_ONBOARDING = "asked_at_onboarding"
        private const val KEY_ONBOARDING_OPEN = "onboarding_open"
    }
}

/**
 * TASK-266: the route of a chat opened by an intent. `MainActivity` is
 * exported, so any app can send the extra; a name taken from it put the
 * attacker's address under a trusted contact's name, in the title and in the
 * "contact not verified" prompt alike. The title is the name the missed
 * notification shows ([ContactStore.trustedName], TASK-441), or the address
 * prefix every unnamed chat shows.
 */
internal fun chatDeepLink(hash: String, contacts: ContactStore): Pair<String, String> =
    hash to (contacts.trustedName(hash) ?: hash.take(8))
