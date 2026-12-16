// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.identity.AddressWidth
import org.min.android.uri.endpoint
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-718: a `min://node` link opened from outside lands on the add-node
 * dialog with the link's fields, and the mail node is chosen there only by
 * the person's own tick.
 */
@RunWith(RobolectricTestRunner::class)
class NodeLinkDialogTest {

    @get:Rule
    val compose = createComposeRule()

    private fun s(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    private val mailId = "5e".repeat(AddressWidth.BYTES)

    /** What `min serve` prints for a node with the mail role, signed "Kolya". */
    private val mailLink = "min://node?h=203.0.113.7&p=4242&id=$mailId&n=Kolya"

    private fun offerOf(link: String): NodeLinkOffer.Add {
        val offer = nodeLinkOffer(link, emptyList())
        assertTrue("scene: $link is a valid link, got $offer", offer is NodeLinkOffer.Add)
        return offer as NodeLinkOffer.Add
    }

    /** The `MainActivity` block of the manifest, as the intro deep-link test reads it. */
    private fun mainActivityBlock(): String {
        val root = listOf(File("src/main"), File("app/src/main"), File("android/app/src/main"))
            .firstOrNull { it.isDirectory }
        assertTrue("src/main not found (cwd=${File(".").absolutePath}) — the probe is broken", root != null)
        val text = File(root, "AndroidManifest.xml").readText()
        val start = text.indexOf("""android:name=".MainActivity"""")
        assertTrue("no MainActivity in the manifest", start >= 0)
        return text.substring(start, text.indexOf("</activity>", start))
    }

    @Test
    fun a_node_link_opens_add_server_filled() {
        // The link reaches the app at all: a VIEW filter for min://node.
        assertTrue(
            "no <data android:scheme=\"min\" android:host=\"node\" /> in the MainActivity block",
            Regex("""<data\s+android:scheme="min"\s+android:host="node"\s*/>""")
                .containsMatchIn(mainActivityBlock()),
        )

        // The dialog shows the link's address and its signature.
        val offer = offerOf(mailLink)
        compose.setContent { MinTheme { NodeLinkDialog(offer = offer, onDismiss = {}, onConfirm = {}) } }
        compose.onNodeWithText(s(R.string.net_node_link_title)).assertExists()
        compose.onNodeWithText("203.0.113.7:4242").assertExists()
        compose.onNodeWithText("Kolya").assertExists()

        // A broken link adds nothing and says so; so does one already saved.
        assertEquals(NodeLinkOffer.Broken, nodeLinkOffer("min://node?h=203.0.113.7", emptyList()))
        assertEquals(NodeLinkOffer.Broken, nodeLinkOffer("min://node?h=203.0.113.7&p=1&h=evil", emptyList()))
        assertEquals(NodeLinkOffer.Known, nodeLinkOffer(mailLink, listOf(mailLink)))
    }

    @Test
    fun a_broken_node_link_is_refused_in_words() {
        compose.setContent { MinTheme { NodeLinkRefusal(NodeLinkOffer.Broken, onDismiss = {}) } }
        compose.onNodeWithText(s(R.string.net_node_link_broken_title)).assertExists()
        compose.onNodeWithText(s(R.string.net_node_link_broken)).assertExists()
    }

    @Test
    fun add_server_mail_choice_is_explicit() {
        var confirmed: Boolean? = null
        val offer = offerOf(mailLink)
        compose.setContent {
            MinTheme { NodeLinkDialog(offer = offer, onDismiss = {}, onConfirm = { confirmed = it }) }
        }
        val box = compose.onNode(hasText(s(R.string.net_node_link_mail), substring = true) and isToggleable())
        box.assertIsOff()
        val add = compose.onNode(hasText(s(R.string.net_add_confirm)) and hasClickAction())

        // Unticked: "Add" leaves the mail node as it was.
        add.performClick()
        assertEquals(false, confirmed)
        assertNull("an unticked box chose a mail node", mailNodeChoice(offer.link, mailHere = false))

        // Ticked: this node becomes the mail node, with no tap elsewhere.
        box.performClick()
        box.assertIsOn()
        add.performClick()
        assertEquals(true, confirmed)
        assertEquals(mailId, mailNodeChoice(offer.link, mailHere = true))

        // A node without the mail role offers no box and chooses nothing.
        val plain = offerOf("min://node?h=203.0.113.7&p=4242")
        assertNull(mailNodeChoice(plain.link, mailHere = true))
    }

    @Test
    fun a_node_without_mail_offers_no_mail_box() {
        val offer = offerOf("min://node?h=203.0.113.7&p=4242&n=Kolya")
        compose.setContent { MinTheme { NodeLinkDialog(offer = offer, onDismiss = {}, onConfirm = {}) } }
        compose.onNodeWithText("Kolya").assertExists()
        compose.onNodeWithText(s(R.string.net_node_link_mail)).assertDoesNotExist()
    }

    /**
     * TASK-776: a wrapped link with more roads opens the same dialog on its
     * first road; a link whose numbered roads break the rules is refused as broken.
     */
    @Test
    fun a_link_with_more_roads_is_offered_on_its_first() {
        val wrapped = "$mailLink&w=t1.${"ab".repeat(32)}.16-64.0-32.0-2.15-60"
        val offer = offerOf("$wrapped&h1=198.51.100.9&p1=443&m1=w")
        assertEquals("203.0.113.7:4242", offer.uri.endpoint())
        assertEquals(2, offer.uri.profiles.size)
        assertEquals(NodeLinkOffer.Broken, nodeLinkOffer("$wrapped&h2=198.51.100.9&p2=443", emptyList()))
        // A plain link carries one road: a second one could lead anywhere.
        assertEquals(NodeLinkOffer.Broken, nodeLinkOffer("$mailLink&h1=198.51.100.9&p1=443", emptyList()))
    }
}
