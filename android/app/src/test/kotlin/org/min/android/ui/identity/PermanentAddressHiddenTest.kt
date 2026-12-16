// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.identity

import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.layout.Column
import androidx.compose.ui.test.SemanticsNodeInteractionsProvider
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import javax.crypto.spec.SecretKeySpec
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.R
import org.min.android.addrHex
import org.min.android.addrHexGrouped
import org.min.android.security.PrefSealer
import org.min.android.security.SensitiveClipboard
import org.min.android.security.cachedMasterKey
import org.min.android.security.forgetMasterKey
import org.min.android.ui.about.AboutScreen
import org.min.android.ui.contacts.CardShowPane
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowLooper
import uniffi.min_ffi.IdentityInfo
import uniffi.min_ffi.NoHandle
import uniffi.min_ffi.NodeApi

/**
 * TASK-809: the permanent address (the destination hash of the active
 * identity) is not handed out by default. Account and the card on "Show"
 * do not show it; About keeps it for troubleshooting, hidden until asked
 * for, under a warning. Each "not shown" is read by the same text probe
 * that finds the name on the same screen (the control).
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h2000dp")
class PermanentAddressHiddenTest {

    @get:Rule
    val compose = createComposeRule()

    private val app get() = RuntimeEnvironment.getApplication() as MinApp

    private val hex = addrHex("5e1a")
    private val grouped = addrHexGrouped("5e1a")

    /** Any shown piece of the address: its first group, bare or grouped. */
    private val piece = hex.take(4)

    private class OneAccount(private val address: String) : NodeApi(NoHandle) {
        override fun identityLoad(name: String) = IdentityInfo(name, "", address, "", "", null)
    }

    @Before
    fun softwareSealKey() {
        cachedMasterKey(PrefSealer.MASTER_ALIAS) { SecretKeySpec(ByteArray(32) { 7 }, "AES") }
    }

    @After
    fun dropSealKey() = forgetMasterKey(PrefSealer.MASTER_ALIAS)

    private fun SemanticsNodeInteractionsProvider.countText(text: String): Int =
        onAllNodes(hasText(text, substring = true), useUnmergedTree = true).fetchSemanticsNodes().size

    private fun readyVm(): IdentityViewModel {
        app.installNodeApi(OneAccount(hex))
        app.activeIdentity = "Ana"
        val vm = IdentityViewModel(app)
        val until = System.currentTimeMillis() + 2_000
        while (vm.state.value !is IdentityUi.Ready && System.currentTimeMillis() < until) {
            ShadowLooper.idleMainLooper()
            Thread.sleep(10)
        }
        return vm
    }

    @Test
    fun account_screen_does_not_show_permanent_address() {
        val vm = readyVm()
        assertEquals("the account is loaded", grouped, (vm.state.value as IdentityUi.Ready).hashGrouped)
        compose.setContent { MinTheme { IdentityScreen(onBack = {}, vm = vm) } }
        compose.waitForIdle()
        // Control: the probe finds the name drawn on the same screen.
        assertTrue("the name is on Account", compose.countText("Ana") > 0)
        assertEquals("no piece of the address on Account", 0, compose.countText(piece))
        assertEquals("no «Copy» on Account", 0, compose.countText(app.getString(R.string.id_copy)))
    }

    @Test
    fun card_show_does_not_show_permanent_address() {
        compose.setContent {
            MinTheme {
                Column {
                    CardShowPane(frames = null, me = IdentityUi.Ready("Ana", grouped), notice = null, onTap = {}, onLink = {})
                }
            }
        }
        compose.waitForIdle()
        assertTrue("the name is on the card", compose.countText("Ana") > 0)
        assertEquals("no piece of the address on the card", 0, compose.countText(piece))
    }

    @Test
    fun about_shows_the_address_only_after_reveal() {
        app.installNodeApi(OneAccount(hex))
        app.activeIdentity = "Ana"
        compose.setContent { MinTheme { AboutScreen(onBack = {}, onOpenLicenses = {}) } }
        val show = app.getString(R.string.about_address_show)
        compose.waitUntil(5_000) { compose.countText(show) > 0 }
        // Hidden at first, with the warning already in view.
        assertEquals("hidden until asked for", 0, compose.countText(piece))
        assertTrue("the warning stands by the reveal", compose.countText(app.getString(R.string.about_address_warning)) > 0)

        compose.onNodeWithText(show, useUnmergedTree = true).performScrollTo().performClick()
        compose.waitForIdle()
        assertTrue("the address after the reveal", compose.countText(piece) > 0)

        // The copy is the bare value, marked sensitive and short-lived like a secret.
        compose.onNodeWithText(app.getString(R.string.id_copy), useUnmergedTree = true).performScrollTo().performClick()
        compose.waitForIdle()
        val clip = (app.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).primaryClip!!
        assertEquals(hex, clip.getItemAt(0).text.toString())
        assertTrue(clip.description.extras.getBoolean(SensitiveClipboard.EXTRA_IS_SENSITIVE))
    }
}
