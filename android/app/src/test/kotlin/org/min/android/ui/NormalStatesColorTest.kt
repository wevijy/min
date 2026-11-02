// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.toPixelMap
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onRoot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.node.ConnStatus
import org.min.android.ui.chat.ChatHeader
import org.min.android.ui.nearby.Presence
import org.min.android.ui.settings.SettingsScreen
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-559: red means something went wrong. An ordinary navigation row and
 * a peer that is simply not around are normal, so neither may wear the
 * error colour. The theme's error is swapped for magenta, which nothing else
 * in the palette is, and the pixels are searched for it.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h900dp")
class NormalStatesColorTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()

    @Composable
    private fun ErrorIsMagenta(content: @Composable () -> Unit) = MinTheme {
        MaterialTheme(colorScheme = MaterialTheme.colorScheme.copy(error = MAGENTA), content = content)
    }

    private fun magentaPixels(image: ImageBitmap): Int {
        val map = image.toPixelMap()
        var n = 0
        for (x in 0 until map.width) {
            for (y in 0 until map.height) {
                val c = map[x, y]
                if (c.red > 0.85f && c.green < 0.2f && c.blue > 0.85f) n++
            }
        }
        return n
    }

    @Test
    fun normalStatesNotErrorColored() {
        val rows = listOf(
            R.string.s_account, R.string.s_net, R.string.s_privacy, R.string.s_interface,
            R.string.s_data, R.string.s_recovery_backup, R.string.s_about,
        )
        val probe = mutableStateOf(false)
        compose.setContent {
            ErrorIsMagenta {
                if (probe.value) {
                    // Live control: the error colour, drawn, is found.
                    Text("████", color = MaterialTheme.colorScheme.error)
                } else {
                    SettingsScreen(
                        current = "settings", onTab = {}, onOpenIdentity = {}, onOpenNet = {},
                        onOpenPrivacy = {}, onOpenInterface = {}, onOpenData = {},
                        onOpenRecoveryBackup = {}, onOpenAbout = {},
                    )
                }
            }
        }
        val red = rows.associate { id ->
            val title = app.getString(id)
            title to magentaPixels(compose.onNode(hasText(title) and hasClickAction()).captureToImage())
        }.filterValues { it > 0 }
        assertEquals("settings rows in the error colour", emptyMap<String, Int>(), red)

        probe.value = true
        compose.waitForIdle()
        assertTrue("the probe is blind", magentaPixels(compose.onRoot().captureToImage()) > 0)
    }

    @Test
    fun offlinePeerIsNotAnError() {
        compose.setContent {
            ErrorIsMagenta {
                ChatHeader(
                    peerName = "Boris", peerPhoto = null, isSaved = false, peerStatus = null, verified = false,
                    conn = ConnStatus.OFFLINE, presence = Presence.Away(0L), isPeerTyping = false,
                    pqBinding = null, ttlSel = null, ttlMenuOpen = false, onTtlMenuOpen = {}, onTtlSelect = {},
                    muted = false, onMutedToggle = {}, secureEstablished = true, securePending = false,
                    searchOpen = false, onSearchToggle = {}, onBack = {}, onVerify = {}, onEstablishSecure = {},
                    onAskBugReport = { null }, onOpenProfile = {},
                )
            }
        }
        compose.waitForIdle()
        assertEquals("offline header in the error colour", 0, magentaPixels(compose.onRoot().captureToImage()))
    }

    private companion object {
        val MAGENTA = Color(0xFFFF00FF)
    }
}
