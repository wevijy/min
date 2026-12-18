// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.runtime.Composable
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.junit4.v2.createComposeRule
import javax.crypto.spec.SecretKeySpec
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.addrHex
import org.min.android.security.PrefSealer
import org.min.android.security.cachedMasterKey
import org.min.android.security.forgetMasterKey
import org.min.android.ui.identity.IdentityScreen
import org.min.android.ui.identity.IdentityUi
import org.min.android.ui.identity.IdentityViewModel
import org.min.android.ui.privacy.PrivacySettingsScreen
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
 * TASK-764 AC#2, the screen half of `every_setting_has_a_place` (which reads
 * the sources, so a row whose call is dropped still passes it): each screen
 * of the layout before TASK-720 is drawn and lists, top to bottom, the rows
 * it holds again — the phrase, password and backup in Account above "Log
 * out" and "Delete all data"; the lock, hiding the screen and the clipboard
 * on top of Privacy; the language in Appearance.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h2000dp")
class SettingsOldPlacesRenderTest {

    @get:Rule
    val compose = createComposeRule()

    private class OneAccount(private val address: String) : NodeApi(NoHandle) {
        override fun identityLoad(name: String) = IdentityInfo(name, "", address, "", "", null)
    }

    @Before
    fun softwareSealKey() {
        cachedMasterKey(PrefSealer.MASTER_ALIAS) { SecretKeySpec(ByteArray(32) { 7 }, "AES") }
    }

    @After
    fun dropSealKey() = forgetMasterKey(PrefSealer.MASTER_ALIAS)

    private val tagged = SemanticsMatcher("has a setting tag") {
        it.config.getOrNull(SemanticsProperties.TestTag)?.startsWith("setting:") == true
    }

    /** The settings [screen] places, top to bottom. */
    private fun placesOf(screen: @Composable () -> Unit): List<String> {
        compose.setContent { MinTheme { screen() } }
        compose.waitForIdle()
        return compose.onAllNodes(tagged, useUnmergedTree = true).fetchSemanticsNodes()
            .sortedBy { it.boundsInRoot.top }
            .map { it.config[SemanticsProperties.TestTag].removePrefix("setting:") }
            .distinct()
    }

    @Test
    fun account_holds_recovery_above_log_out() {
        val app = RuntimeEnvironment.getApplication() as MinApp
        app.installNodeApi(OneAccount(addrHex("c0")))
        app.activeIdentity = "Ana"
        val vm = IdentityViewModel(app)
        val until = System.currentTimeMillis() + 2_000
        while (vm.state.value !is IdentityUi.Ready && System.currentTimeMillis() < until) {
            ShadowLooper.idleMainLooper()
            Thread.sleep(10)
        }
        val places = placesOf { IdentityScreen(onBack = {}, vm = vm) }
        assertEquals(
            "Account, top to bottom",
            listOf("NAME", "STATUS", "PHOTO", "AVATAR_COLOR", "PHRASE_ENTRY", "PASSWORD_ENTRY", "BACKUP_ENTRY", "LOGOUT", "DELETE_ALL"),
            places.filter { Setting.valueOf(it).page == SettingsPage.ACCOUNT },
        )
    }

    @Test
    fun privacy_starts_with_this_phone() {
        val places = placesOf { PrivacySettingsScreen(onBack = {}, onOpenAppLock = {}, onOpenBlocked = {}) }
        assertEquals("Privacy opens with what this phone does", listOf("APP_LOCK", "HIDE_SCREEN", "CLEAR_CLIPBOARD"), places.take(3))
        // Control: the rest of the page is drawn and read by the same matcher.
        assertEquals("BLOCKED", places.last())
    }

    @Test
    fun appearance_holds_the_language() {
        val places = placesOf { InterfaceSettingsScreen(onBack = {}, onOpenWallpaper = {}) }
        assertEquals("the language is the last row of Appearance", "LANGUAGE", places.last())
        // Control: an Appearance row that never moved is found as well.
        assertEquals(true, "THEME" in places)
    }
}
