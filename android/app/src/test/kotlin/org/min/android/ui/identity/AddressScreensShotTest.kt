// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.identity

import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.Density
import com.github.takahirom.roborazzi.captureRoboImage
import javax.crypto.spec.SecretKeySpec
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.R
import org.min.android.addrHex
import org.min.android.security.PrefSealer
import org.min.android.security.cachedMasterKey
import org.min.android.security.forgetMasterKey
import org.min.android.ui.about.AboutScreen
import org.min.android.ui.theme.MinTheme
import org.robolectric.ParameterizedRobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowLooper
import uniffi.min_ffi.IdentityInfo
import uniffi.min_ffi.NoHandle
import uniffi.min_ffi.NodeApi

/**
 * TASK-809: Account without the address, and About with it revealed, for
 * the agent's eyes (`scripts/ui-snapshot.sh` writes them next to
 * `ScreenShotTest`'s). `ScreenShotTest` cannot draw these: Account needs a
 * loaded account, and About shows the address group only for one. Each run
 * checks the anchor text is on screen, so a blank render is red.
 */
@RunWith(ParameterizedRobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h1100dp")
class AddressScreensShotTest(private val variant: Variant) {

    @get:Rule
    val compose = createComposeRule()

    private val app get() = RuntimeEnvironment.getApplication() as MinApp

    private class OneAccount : NodeApi(NoHandle) {
        override fun identityLoad(name: String) = IdentityInfo(name, "", addrHex("5e1a"), "", "", null)
    }

    enum class Variant(val id: String, val night: Boolean, val fontScale: Float) {
        LIGHT("light", night = false, fontScale = 1f),
        DARK("dark", night = true, fontScale = 1f),
        LIGHT_FONT_1_3("light-font1.3", night = false, fontScale = 1.3f),
    }

    companion object {
        @JvmStatic
        @ParameterizedRobolectricTestRunner.Parameters(name = "{0}")
        fun params(): List<Array<Any>> = Variant.entries.map { arrayOf<Any>(it) }
    }

    @Before
    fun withAccount() {
        cachedMasterKey(PrefSealer.MASTER_ALIAS) { SecretKeySpec(ByteArray(32) { 7 }, "AES") }
        app.installNodeApi(OneAccount())
        app.activeIdentity = "Anna"
    }

    @After
    fun dropSealKey() = forgetMasterKey(PrefSealer.MASTER_ALIAS)

    private fun show(content: @androidx.compose.runtime.Composable () -> Unit) = compose.setContent {
        MinTheme(useDarkTheme = variant.night) {
            val base = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(base.density, variant.fontScale)) { content() }
        }
    }

    @Test
    fun account() {
        val vm = IdentityViewModel(app)
        val until = System.currentTimeMillis() + 2_000
        while (vm.state.value !is IdentityUi.Ready && System.currentTimeMillis() < until) {
            ShadowLooper.idleMainLooper()
            Thread.sleep(10)
        }
        show { IdentityScreen(onBack = {}, vm = vm) }
        compose.waitForIdle()
        compose.onRoot().captureRoboImage("build/outputs/roborazzi/screens/account_${variant.id}.png")
        assertTrue(compose.onAllNodesWithText("Anna", substring = true).fetchSemanticsNodes().isNotEmpty())
    }

    @Test
    fun about_address_revealed() {
        show { AboutScreen(onBack = {}, onOpenLicenses = {}) }
        val reveal = app.getString(R.string.about_address_show)
        compose.waitUntil(5_000) { compose.onAllNodesWithText(reveal).fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithText(reveal).performScrollTo().performClick()
        compose.waitForIdle()
        compose.onNodeWithText(app.getString(R.string.about_address_hide)).performScrollTo()
        compose.onRoot().captureRoboImage("build/outputs/roborazzi/screens/about_address_${variant.id}.png")
        assertTrue(compose.onAllNodesWithText(app.getString(R.string.about_address_label), substring = true, ignoreCase = true).fetchSemanticsNodes().isNotEmpty())
    }
}
