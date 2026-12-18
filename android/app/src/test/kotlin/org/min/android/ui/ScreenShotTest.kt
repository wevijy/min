// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.unit.Density
import com.github.takahirom.roborazzi.captureRoboImage
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.R
import org.min.android.recovery.RecoverySession
import org.min.android.security.AppLockVault
import org.min.android.security.ByteSealer
import org.min.android.security.LockStore
import org.min.android.service.NodeViewModel
import org.min.android.ui.applock.LockGateScreen
import org.min.android.ui.about.AboutScreen
import org.min.android.ui.backup.BackupSettingsScreen
import org.min.android.ui.chat.ChatScreen
import org.min.android.ui.chats.ChatListScreen
import org.min.android.ui.onboarding.ConnectAsk
import org.min.android.ui.onboarding.OnboardingContent
import org.min.android.ui.onboarding.OnboardingState
import org.min.android.ui.onboarding.OnboardingStep
import org.min.android.ui.onboarding.PhraseCheckState
import org.min.android.ui.applock.AppLockSettingsScreen
import org.min.android.ui.privacy.PrivacySettingsScreen
import org.min.android.ui.recovery.RecoveryGateScreen
import org.min.android.ui.settings.InterfaceSettingsScreen
import org.min.android.ui.settings.NetSettingsScreen
import org.min.android.ui.settings.NotificationsSettingsScreen
import org.min.android.ui.settings.SettingsScreen
import org.min.android.ui.theme.MinTheme
import org.robolectric.ParameterizedRobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowLooper
import uniffi.min_ffi.NodeEvent

/**
 * TASK-560: whole top-level screens rendered on the JVM, for the agent's eyes
 * (`scripts/ui-snapshot.sh` writes them to `build/outputs/roborazzi/screens/`).
 * The component previews cover parts; these are what a person sees on a
 * phone: chat list, chat, settings hub, onboarding, lock and recovery gates.
 *
 * Each run also checks that the screen actually rendered — its anchor text is
 * in the tree — so a screen that silently draws nothing is red, not a blank
 * PNG. Not a golden: renders differ across machines, nothing is compared.
 *
 * The node is fed through [NodeViewModel.reduce], the same entry point the
 * service uses, so the screens run their real code; only the native library
 * is absent, and the FFI reads the screens make come back empty.
 *
 * Names are not set: they live in Keystore-sealed prefs, and `AndroidKeyStore`
 * does not exist on the JVM. Priming the master-key cache with a software key
 * would leak into every later test of the same JVM, so the chat list shows
 * contacts the way it shows an unnamed one (the address head) and Settings
 * shows no own name. Long names are covered by the row previews
 * (`LongTextProvider`).
 */
@RunWith(ParameterizedRobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h740dp")
class ScreenShotTest(private val screen: Screen, private val variant: Variant) {

    @get:Rule
    val compose = createComposeRule()

    private val app get() = RuntimeEnvironment.getApplication() as MinApp

    @Test
    fun screenPreviewsCoverTopLevelScreens() {
        val nodeVm = NodeViewModel(app)
        ShadowLooper.idleMainLooper()
        feed(nodeVm)
        compose.setContent {
            MinTheme(useDarkTheme = variant.night) {
                val base = LocalDensity.current
                CompositionLocalProvider(LocalDensity provides Density(base.density, variant.fontScale)) {
                    screen.content(nodeVm)
                }
            }
        }
        compose.waitForIdle()
        // The shot first: when the anchor is missing, the PNG shows what was drawn instead.
        compose.onRoot().captureRoboImage("build/outputs/roborazzi/screens/${screen.id}_${variant.id}.png")
        // At least one: a title such as "Chats" is also the label of its bottom tab.
        val anchor = screen.anchor(app)
        assertTrue(
            "${screen.id}/${variant.id}: \"$anchor\" is not on screen",
            compose.onAllNodesWithText(anchor, substring = true).fetchSemanticsNodes().isNotEmpty(),
        )
    }

    /** Light, dark, a large font; dense gates also at the largest system font. */
    enum class Variant(val id: String, val night: Boolean, val fontScale: Float) {
        LIGHT("light", night = false, fontScale = 1f),
        DARK("dark", night = true, fontScale = 1f),
        LIGHT_FONT_1_3("light-font1.3", night = false, fontScale = 1.3f),
        LIGHT_FONT_2_0("light-font2.0", night = false, fontScale = 2f),
    }

    enum class Screen(
        val id: String,
        val anchor: (MinApp) -> String,
        val dense: Boolean = false,
        val content: @Composable (NodeViewModel) -> Unit,
    ) {
        CHAT_LIST("chat_list", { it.getString(R.string.chats_title) }, content = { vm ->
            ChatListScreen(
                nodeVm = vm,
                onOpenChat = { _, _ -> }, onOpenGroup = { _, _ -> }, onOpenChannel = { _, _ -> },
                onNewChannel = {}, onOpenGroups = {},
            )
        }),
        CHAT("chat", { LAST_TEXT }, content = { vm ->
            ChatScreen(peerHashHex = PEERS.first().hash, peerName = PEERS.first().name, onBack = {}, onVerify = {}, nodeVm = vm)
        }),
        // TASK-764: the title, the profile card, one card of five sections, "About".
        SETTINGS("settings", { it.getString(R.string.settings_title) }, content = {
            SettingsScreen(
                onOpenIdentity = {}, onOpenNet = {}, onOpenPrivacy = {},
                onOpenInterface = {}, onOpenData = {}, onCheckPhrase = {}, onOpenAbout = {},
            )
        }),
        // TASK-720: the app lock on SettingsGroup rows (TASK-764: only the lock's own rows).
        APP_LOCK("app_lock", { it.getString(R.string.applock_enable) }, content = {
            AppLockSettingsScreen(onBack = {})
        }),
        // TASK-563, TASK-674, TASK-764: Privacy with "This phone" again, and the blocked list.
        PRIVACY("privacy", { it.getString(R.string.s_clip_clear) }, content = {
            PrivacySettingsScreen(onBack = {}, onOpenAppLock = {}, onOpenBlocked = {})
        }),
        // TASK-674: the redesigned settings pages. Account and the phrase read
        // sealed prefs, Data and its "More" the node's file limits — absent on
        // the JVM, so those four are shot on a device.
        NOTIFICATIONS("notifications", { it.getString(R.string.notif_content_name) }, content = {
            NotificationsSettingsScreen(onBack = {})
        }),
        // TASK-764: the one list of nodes is a group of Network.
        NETWORK("network", { it.getString(R.string.net_relay_title) }, content = { vm ->
            NetSettingsScreen(nodeVm = vm, onBack = {})
        }),
        APPEARANCE("appearance", { it.getString(R.string.iface_accent) }, content = {
            InterfaceSettingsScreen(onBack = {}, onOpenWallpaper = {})
        }),
        ABOUT("about", { it.getString(R.string.about_tagline) }, content = {
            AboutScreen(onBack = {}, onOpenLicenses = {})
        }),
        BACKUP("backup", { it.getString(R.string.backup_import) }, content = {
            BackupSettingsScreen(onBack = {})
        }),
        ONBOARDING_NAME("onboarding_name", { it.getString(R.string.onb_start) }, content = {
            OnboardingContent(
                step = 0, name = OWN_NAME, ui = OnboardingState(),
                onName = {}, onStart = {}, onSaved = {}, onConnect = {},
            )
        }),
        ONBOARDING_CONNECT("onboarding_connect", { it.getString(R.string.onb_connect_title) }, content = {
            OnboardingContent(
                step = 2, name = OWN_NAME, ui = OnboardingState(done = true, mnemonic = PHRASE),
                onName = {}, onStart = {}, onSaved = {}, onConnect = {},
                asks = listOf(ConnectAsk.NOTIFICATIONS, ConnectAsk.NEARBY_DEVICES, ConnectAsk.BLUETOOTH),
            )
        }),
        ONBOARDING_PHRASE("onboarding_phrase", { it.getString(R.string.onb_backup_title) }, content = {
            OnboardingContent(
                step = 1, name = OWN_NAME, ui = OnboardingState(done = true, mnemonic = PHRASE),
                onName = {}, onStart = {}, onSaved = {}, onConnect = {},
            )
        }),
        // TASK-804: the explainer before the file manager, and the phrase check.
        ONBOARDING_RESTORE("onboarding_restore", { it.getString(R.string.onb_restore_title) }, content = {
            OnboardingContent(
                step = OnboardingStep.RESTORE, name = "", ui = OnboardingState(),
                onName = {}, onStart = {}, onSaved = {}, onConnect = {},
            )
        }),
        ONBOARDING_CHECK("onboarding_check", { it.getString(R.string.onb_check_title) }, content = {
            OnboardingContent(
                step = OnboardingStep.CHECK, name = OWN_NAME, ui = OnboardingState(done = true, mnemonic = PHRASE),
                onName = {}, onStart = {}, onSaved = {}, onConnect = {},
                check = PhraseCheckState(PHRASE.split(" "), positions = listOf(2, 11, 20)),
            )
        }),
        LOCK("lock", { it.getString(R.string.applock_enter_pin) }, dense = true, content = {
            LockGateScreen(vault = vault(MemoryStore()), onUnlocked = {})
        }),
        RECOVERY_GATE("recovery_gate", { it.getString(R.string.recovery_gate_title) }, dense = true, content = {
            val store = MemoryStore()
            RecoveryGateScreen(session = RecoverySession(store, vault(store), opens = { _, _ -> false }), onReauthed = {})
        }),
    }

    private class MemoryStore : LockStore {
        val strings = mutableMapOf<String, String>()
        val bools = mutableMapOf<String, Boolean>()
        override fun string(key: String): String? = strings[key]
        override fun bool(key: String): Boolean = bools[key] ?: false
        override fun int(key: String): Int = 0
        override fun write(strings: Map<String, String?>, bools: Map<String, Boolean>, ints: Map<String, Int>): Boolean {
            strings.forEach { (k, v) -> if (v == null) this.strings.remove(k) else this.strings[k] = v }
            this.bools.putAll(bools)
            return true
        }
    }

    private object NoPin : ByteSealer {
        override fun seal(plaintext: ByteArray): String = ""
        override fun unseal(blob: String): ByteArray? = null
    }

    companion object {
        const val OWN_NAME = "Anna"
        const val LAST_TEXT = "See you at the metro at six"

        /** Peers of the fake feed: address, name, last line. */
        val PEERS = listOf(
            Peer("a1".repeat(16), "Boris", LAST_TEXT),
            Peer("b2".repeat(16), "Konstantin Konstantinopolsky from the courtyard next door", "Ok"),
            Peer("c3".repeat(16), "Vera", "Happy birthday!"),
        )

        const val BASE_TS = 1_700_000_000.0

        val PHRASE = List(24) { "word${it + 1}" }.joinToString(" ")

        private fun vault(store: LockStore) = AppLockVault(store, NoPin)

        @JvmStatic
        @ParameterizedRobolectricTestRunner.Parameters(name = "{0}-{1}")
        fun params(): List<Array<Any>> = Screen.entries.flatMap { screen ->
            Variant.entries
                .filter { it != Variant.LIGHT_FONT_2_0 || screen.dense }
                .map { arrayOf<Any>(screen, it) }
        }
    }

    data class Peer(val hash: String, val name: String, val text: String)

    /** Two messages per peer, the newest last. */
    private fun feed(vm: NodeViewModel) {
        PEERS.forEachIndexed { i, peer ->
            vm.reduce(received(peer.hash, BASE_TS + i * 60.0, "Hi, are you nearby?"))
            vm.reduce(received(peer.hash, BASE_TS + i * 60.0 + 30.0, peer.text))
        }
        ShadowLooper.idleMainLooper()
    }

    private fun received(peer: String, ts: Double, text: String) = NodeEvent.LxmfReceived(
        sourceHashHex = peer,
        timestampUnix = ts,
        title = "",
        content = text,
        verified = true,
        replyQuote = null,
        replyTo = null,
        image = null,
        files = emptyList(),
        fileIdHex = null,
        fileName = null,
        voice = false,
        resourceRhashHex = null,
        viaRelay = false,
        receivedAtMs = (ts * 1000).toLong(),
        attachmentsDropped = 0u,
    )
}
