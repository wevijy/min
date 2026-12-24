// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.LocalSaveableStateRegistry
import androidx.compose.runtime.saveable.SaveableStateRegistry
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.service.FakeSetupServer
import org.min.android.service.NodeSetup
import org.min.android.service.NodeSetupPlace
import org.min.android.service.NodeSetupProblem
import org.min.android.service.NodeSetupState
import org.min.android.service.SetUpNode
import org.min.android.service.TEST_NODE_LINK
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import uniffi.min_ffi.NodeAdvice
import uniffi.min_ffi.NodeAdviceTopic
import uniffi.min_ffi.NodeInstallException
import uniffi.min_ffi.NodePackageManager
import uniffi.min_ffi.NodeServerLogin

/** TASK-877: the pages that put a node on the person's own server. */
@RunWith(RobolectricTestRunner::class)
class NodeSetupPageTest {

    @get:Rule
    val compose = createComposeRule()

    private val server = FakeSetupServer()
    private val added = mutableListOf<String>()
    private val setup = NodeSetup(CoroutineScope(Dispatchers.Unconfined), add = {
        added += it
        it
    }, server = server)
    private var open by mutableStateOf(true)
    private var left = 0
    private var published = true
    private val registry = SaveableStateRegistry(null) { true }

    private fun s(id: Int, vararg args: Any) = RuntimeEnvironment.getApplication().getString(id, *args)

    private fun show() = compose.setContent {
        CompositionLocalProvider(LocalSaveableStateRegistry provides registry) {
            MinTheme {
                rememberSaveable { "control" }
                if (open) NodeSetupFlow(setup, { false }, {}, onBack = { left++ }, onOpenNode = {}, published = published)
            }
        }
    }

    private fun type(label: Int, text: String) =
        compose.onNode(hasText(s(label)) and hasSetTextAction()).performScrollTo().performTextReplacement(text)

    private fun press(label: Int) = compose.onNode(hasText(s(label)) and hasClickAction()).performScrollTo().performClick()

    private fun said(id: Int, vararg args: Any) = compose.onNodeWithText(s(id, *args)).assertExists()

    @Test
    fun from_the_form_to_the_node_and_no_secret_in_the_saved_state() {
        show()
        press(R.string.node_setup_go_on)
        said(R.string.node_setup_need_host)
        type(R.string.node_setup_host, "203.0.113.7")
        type(R.string.node_setup_password, SECRET)
        press(R.string.node_setup_go_on)
        compose.onNodeWithText("SHA256:one").assertExists()
        assertEquals("sent before the key was confirmed", 0, server.requests.size)

        val saved = registry.performSave().toString()
        assertTrue("the registry saves nothing at all: $saved", "control" in saved)
        assertFalse(SECRET in saved)

        press(R.string.node_setup_install)
        assertEquals(NodeServerLogin.Password(SECRET), server.requests.single().login)
        server.ready()
        said(R.string.node_setup_ready)
        assertEquals(listOf(TEST_NODE_LINK), added)
        press(R.string.node_setup_done)
        assertEquals(1, left)
        assertEquals(NodeSetupState.Form(), setup.state.value)
    }

    /** Before the first release there is nothing to log in for, so no password leaves the phone. */
    @Test
    fun nothing_is_sent_before_the_first_release() {
        published = false
        show()
        said(R.string.node_setup_unpublished)
        type(R.string.node_setup_host, "203.0.113.7")
        type(R.string.node_setup_password, SECRET)
        compose.onNode(hasText(s(R.string.node_setup_go_on)) and hasClickAction()).performScrollTo().assertIsNotEnabled()
        press(R.string.node_setup_go_on)
        assertEquals(NodeSetupState.Form(), setup.state.value)
        assertEquals(0, server.requests.size)
    }

    @Test
    fun a_refusal_keeps_what_was_typed() {
        show()
        type(R.string.node_setup_host, "203.0.113.7")
        type(R.string.node_setup_password, SECRET)
        press(R.string.node_setup_go_on)
        press(R.string.node_setup_install)
        server.fail(NodeInstallException.WrongPassword())
        said(R.string.node_setup_wrong_password)
        press(R.string.node_setup_go_on)
        assertEquals(NodeServerLogin.Password(SECRET), server.requests.last().login)
        assertEquals(2, server.requests.size)
    }

    /** A key with a password for `sudo` is told of that password on both pages about an old server. */
    @Test
    fun an_old_server_warns_of_the_sudo_password() {
        val login = NodeLoginInput().apply { user = "anna"; byKey = true; key = "k" }
        var state by mutableStateOf<NodeSetupState>(NodeSetupState.OldServer)
        compose.setContent {
            MinTheme { NodeSetupPage(state, NodeSetupPlace("h"), login, null, null, NodeSetupActions()) }
        }
        val warning = s(R.string.node_setup_old_password)
        for (page in listOf(NodeSetupState.OldServer, NodeSetupState.ConfirmKey("SHA256:old", "ssh-ed25519", false))) {
            state = page
            login.sudoPassword = ""
            compose.onNodeWithText(warning).assertDoesNotExist()
            login.sudoPassword = SECRET
            compose.onNodeWithText(warning).assertExists()
        }
    }

    @Test
    fun leaving_drops_the_password_and_keeps_the_address() {
        show()
        type(R.string.node_setup_host, "203.0.113.7")
        type(R.string.node_setup_password, SECRET)
        open = false
        compose.waitForIdle()
        open = true
        compose.waitForIdle()
        compose.onNodeWithText("203.0.113.7").assertExists()
        press(R.string.node_setup_go_on)
        said(R.string.node_setup_need_password)
    }

    @Test
    fun a_foreign_address_is_added_only_by_its_own_button() {
        show()
        type(R.string.node_setup_host, "203.0.113.7")
        type(R.string.node_setup_password, SECRET)
        press(R.string.node_setup_go_on)
        press(R.string.node_setup_install)
        server.otherAddress()
        compose.onNodeWithText("node.example.org").assertExists()
        assertEquals(emptyList<String>(), added)
        press(R.string.node_setup_other_no)
        assertEquals(emptyList<String>(), added)
        said(R.string.node_setup_go_on)
    }

    @Test
    fun the_input_is_emptied_whole() {
        val input = NodeLoginInput().apply {
            user = "anna"
            password = SECRET
            key = SECRET
            passphrase = SECRET
            sudoPassword = SECRET
        }
        assertEquals(SECRET, input.forServer().sudoPassword)
        input.clear()
        assertFalse(input.hasSecret)
        assertTrue(input.isRoot)
    }

    @Test
    fun a_field_is_checked_before_anything_is_sent() {
        val place = NodeSetupPlace("h")
        val login = NodeLoginInput().apply { password = "p" }
        assertEquals(null, setupFormFault(place, login))
        assertEquals(SetupField.HOST, setupFormFault(NodeSetupPlace(" "), login)?.first)
        assertEquals(SetupField.SSH_PORT, setupFormFault(place.copy(port = "0"), login)?.first)
        assertEquals(SetupField.NODE_PORT, setupFormFault(place.copy(nodePort = "70000"), login)?.first)
        assertEquals(SetupField.KEY, setupFormFault(place, login.apply { byKey = true })?.first)
        assertEquals(SetupField.USER, setupFormFault(place, login.apply { user = "" })?.first)
    }

    @Test
    fun every_problem_has_its_own_words() {
        val titles = NodeSetupProblem.entries.map { s(problemText(it).title) }
        assertEquals(NodeSetupProblem.entries.size, titles.toSet().size)
    }

    private fun node(root: Boolean, vararg advice: NodeAdvice) =
        SetUpNode(TEST_NODE_LINK, false, true, advice.toList(), root, byKey = false, sshPort = 2222, passwordExposed = false)

    @Test
    fun the_firewall_command_never_shuts_the_door_we_came_by() {
        fun advice(manager: NodePackageManager) = NodeAdvice(NodeAdviceTopic.FIREWALL, false, manager, 22u, 9u)
        // The node's port is the link's, whatever the server names.
        assertEquals(
            "apt install ufw && ufw allow 2222/tcp && ufw allow 22/tcp && ufw allow 24123/tcp && ufw enable",
            serverAdvice(node(true, advice(NodePackageManager.APT))).single().command,
        )
        assertEquals(
            "sudo dnf install firewalld && sudo systemctl enable --now firewalld && " +
                "sudo firewall-cmd --permanent --add-port=2222/tcp --add-port=22/tcp --add-port=24123/tcp && " +
                "sudo firewall-cmd --reload",
            serverAdvice(node(false, advice(NodePackageManager.DNF))).single().command,
        )
    }

    @Test
    fun only_what_is_not_in_order_is_advised() {
        val done = NodeAdvice(NodeAdviceTopic.UPDATES, true, null, null, null)
        val unknown = NodeAdvice(NodeAdviceTopic.SSH_KEY_ONLY, null, null, null, null)
        assertEquals(listOf(R.string.node_advice_keys), serverAdvice(node(true, done, unknown)).map { it.title })
        assertEquals(
            listOf(R.string.node_advice_password),
            serverAdvice(node(true, done).copy(passwordExposed = true)).map { it.title },
        )
    }

    private companion object {
        const val SECRET = "correct-horse-7"
    }
}
