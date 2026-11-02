// SPDX-License-Identifier: Apache-2.0
package org.min.android.entry

import android.Manifest
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.junit4.v2.createComposeRule
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MainActivity
import org.min.android.MinApp
import org.min.android.group.GroupReducer
import org.min.android.service.MinService
import org.min.android.service.MissedSource
import org.min.android.ui.chats.ChatFolder
import org.min.android.ui.chats.FeedItem
import org.min.android.ui.chats.folderUnreadCounts
import org.min.android.ui.groups.OpenCreatedGroup
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * TASK-565: the ways into the app — no permission dialog before
 * onboarding, a group's notification opens the group, a created group opens
 * at once, and a folder's badge counts what is unread.
 */
@RunWith(RobolectricTestRunner::class)
class EntryPathsTest {

    @get:Rule
    val compose = createComposeRule()

    @Test
    @Config(sdk = [34])
    fun noPermissionPromptBeforeOnboarding() {
        MinApp.from(RuntimeEnvironment.getApplication()).isOnboarded = false
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        val asked = shadowOf(activity).lastRequestedPermission
        assertNull("a first start asks nothing: ${asked?.requestedPermissions?.toList()}", asked)
    }

    @Test
    @Config(sdk = [34])
    fun permissionsAreAskedOnceOnboarded() {
        // Control arm: the same start after onboarding does ask — the probe sees requests.
        MinApp.from(RuntimeEnvironment.getApplication()).isOnboarded = true
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        val asked = shadowOf(activity).lastRequestedPermission
        assertTrue(
            "the notification permission is asked",
            asked?.requestedPermissions?.contains(Manifest.permission.POST_NOTIFICATIONS) == true,
        )
    }

    @Test
    fun groupNotificationDeepLinksToGroup() {
        val gid = "ab".repeat(16)
        assertEquals(MinService.EXTRA_OPEN_GROUP_ID to gid, MissedSource.tapExtra(FeedItem.groupKey(gid)))
        // Control: a direct chat keeps its own extra; a channel opens the list.
        assertEquals(MinService.EXTRA_OPEN_CHAT_HASH to "cd".repeat(16), MissedSource.tapExtra("cd".repeat(16)))
        assertNull(MissedSource.tapExtra(FeedItem.channelKey("ef".repeat(16))))
        assertNull("a summary of several chats opens the list", MissedSource.tapExtra(null))
    }

    @Test
    fun createdGroupOpens() {
        val me = "aa".repeat(16)
        assertTrue("own creation: only me", GroupReducer.createdByMe(listOf(me.uppercase()), me))
        assertFalse("a Welcome lists others", GroupReducer.createdByMe(listOf(me, "bb".repeat(16)), me))

        val created = mutableStateOf<Pair<String, String>?>(null)
        val opened = mutableListOf<Pair<String, String>>()
        compose.setContent {
            OpenCreatedGroup(created.value, onOpen = { g, n -> opened += g to n }, onConsumed = { created.value = null })
        }
        compose.runOnUiThread { created.value = "cc".repeat(16) to "Hikers" }
        compose.waitForIdle()
        assertEquals(listOf("cc".repeat(16) to "Hikers"), opened)
        assertNull("consumed: no second open", created.value)
    }

    @Test
    fun folderBadgeCountsUnread() {
        val feed = listOf(
            FeedItem.Direct("d1", "Ann", "", 0L, unread = 3),
            FeedItem.Direct("d2", "Boris", "", 0L, unread = 0),
            FeedItem.Direct("d3", "Vera", "", 0L, unread = 2),
            FeedItem.Group("g1", "Hikers", "", 0L, unread = 0),
        )
        val counts = folderUnreadCounts(feed)
        assertEquals("all: unread messages, not 4 chats", 5, counts[ChatFolder.All])
        assertEquals(5, counts[ChatFolder.Direct])
        assertEquals("nothing unread: no badge", 0, counts[ChatFolder.Groups])
    }
}
