// SPDX-License-Identifier: Apache-2.0
package org.min.android.navigation

import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.navigation.NavHostController
import androidx.navigation.compose.rememberNavController
import javax.crypto.spec.SecretKeySpec
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.R
import org.min.android.security.PrefSealer
import org.min.android.security.cachedMasterKey
import org.min.android.security.forgetMasterKey
import org.min.android.ui.settings.SETTINGS_SEARCH_BUTTON_TAG
import org.min.android.ui.settings.Setting
import org.min.android.ui.settings.SettingJump
import org.min.android.ui.settings.hitTag
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-726: the search in Settings driven through the real [MinNavGraph]:
 * the magnifier on the Settings tab opens it, a hit opens its row's page and
 * the row takes the light, and «Back» returns to the results with the query
 * still in the field.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h2000dp")
class SettingsSearchFlowTest {

    @get:Rule
    val compose = createComposeRule()

    private val app get() = RuntimeEnvironment.getApplication() as MinApp
    private lateinit var nav: NavHostController

    @Before
    fun softwareSealKey() {
        cachedMasterKey(PrefSealer.MASTER_ALIAS) { SecretKeySpec(ByteArray(32) { 7 }, "AES") }
    }

    @After
    fun dropSealKey() {
        forgetMasterKey(PrefSealer.MASTER_ALIAS)
        SettingJump.aim(null)
    }

    private fun route() = nav.currentBackStackEntry?.destination?.route

    @Test
    fun search_hit_opens_its_page_and_back_keeps_the_query() {
        app.activeIdentity = "Ana"
        compose.setContent {
            MinTheme(useDarkTheme = false) {
                val controller = rememberNavController()
                nav = controller
                MinNavGraph(isOnboarded = true, navController = controller)
            }
        }
        compose.waitForIdle()
        compose.onNode(hasText(app.getString(R.string.tab_settings)), useUnmergedTree = true).performClick()
        compose.waitForIdle()
        compose.onNode(hasTestTag(SETTINGS_SEARCH_BUTTON_TAG)).performClick()
        compose.waitForIdle()
        assertEquals(Routes.SETTINGS_SEARCH, route())

        compose.onNode(hasSetTextAction()).performTextInput("lock")
        compose.waitForIdle()
        compose.onNode(hasTestTag(hitTag(Setting.APP_LOCK)), useUnmergedTree = true).performClick()
        compose.waitForIdle()
        assertEquals("the hit opens Privacy", Routes.PRIVACY, route())
        compose.waitUntil(5_000) {
            compose.onAllNodes(hasTestTag("setting:${Setting.APP_LOCK.name}"), useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()
        }
        assertNull("the row took the light", SettingJump.pending)

        compose.runOnUiThread { nav.popBackStack() }
        compose.waitForIdle()
        assertEquals("back on the results", Routes.SETTINGS_SEARCH, route())
        assertEquals(
            "the query is still there",
            1,
            compose.onAllNodes(hasSetTextAction() and hasText("lock"), useUnmergedTree = true).fetchSemanticsNodes().size,
        )
        assertEquals(
            "and so is the hit",
            1,
            compose.onAllNodes(hasTestTag(hitTag(Setting.APP_LOCK)), useUnmergedTree = true).fetchSemanticsNodes().size,
        )
    }
}
