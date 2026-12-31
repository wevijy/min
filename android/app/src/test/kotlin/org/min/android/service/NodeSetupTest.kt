// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import java.io.File
import java.lang.reflect.Modifier
import java.util.IdentityHashMap
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import uniffi.min_ffi.InstalledNode
import uniffi.min_ffi.NodeInstallException
import uniffi.min_ffi.NodeInstallListener
import uniffi.min_ffi.NodeInstallOutcome
import uniffi.min_ffi.NodeInstallRequest
import uniffi.min_ffi.NodeInstallStep
import uniffi.min_ffi.NodeInstallerInterface
import uniffi.min_ffi.NodeServerKey
import uniffi.min_ffi.NodeServerLogin

internal const val TEST_NODE_LINK = "min://node?h=203.0.113.7&p=24123&w=n1.abababababababababababababababababababababababababababababababab.0-0"

/** A server that answers what the test says. */
internal class FakeSetupServer : NodeSetupServer {
    var keyAnswer: (allowClassical: Boolean) -> NodeServerKey = { NodeServerKey("SHA256:one", "ssh-ed25519", "kex", !it) }
    val keysAsked = mutableListOf<String>()
    val requests = mutableListOf<NodeInstallRequest>()
    var listener: NodeInstallListener? = null
    var outcome = CompletableDeferred<NodeInstallOutcome>()
    var cancelled = 0

    override suspend fun key(host: String, port: UShort, allowClassical: Boolean): NodeServerKey {
        keysAsked += "$host:$port"
        return keyAnswer(allowClassical)
    }

    override fun installer() = object : NodeInstallerInterface {
        override fun cancel() {
            cancelled++
            outcome.completeExceptionally(NodeInstallException.Cancelled())
        }

        override suspend fun run(request: NodeInstallRequest, listener: NodeInstallListener): NodeInstallOutcome {
            requests += request
            this@FakeSetupServer.listener = listener
            return outcome.await()
        }
    }

    fun ready(link: String = TEST_NODE_LINK) =
        outcome.complete(NodeInstallOutcome.Ready(InstalledNode(link, false, true, emptyList())))

    fun otherAddress(link: String = TEST_NODE_LINK) = outcome.complete(
        NodeInstallOutcome.OtherAddress(listOf("node.example.org"), InstalledNode(link, true, null, emptyList())),
    )

    fun fail(e: Exception) {
        val failing = outcome
        outcome = CompletableDeferred()
        failing.completeExceptionally(e)
    }
}

/** TASK-877: putting a node on the person's own server, without a server. */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
class NodeSetupTest {
    private val server = FakeSetupServer()
    private val added = mutableListOf<String>()
    private val unseen = mutableListOf<NodeSetupState>()
    private val setup = NodeSetup(
        TestScope(UnconfinedTestDispatcher()),
        add = {
            added += it
            it
        },
        onUnseenEnd = { unseen += it },
        server = server,
    ).apply {
        entered()
        edit(NodeSetupPlace(host = " 203.0.113.7 "))
    }

    private fun login() = NodeSetupLogin("anna", NodeServerLogin.Password(SECRET), "$SECRET-sudo")

    private fun install() {
        setup.submit(login(), russian = true)
        setup.confirm(login(), russian = true)
    }

    @Test
    fun nothing_is_sent_until_the_server_key_is_confirmed() {
        setup.submit(login(), russian = true)
        assertEquals(listOf("203.0.113.7:22"), server.keysAsked)
        assertEquals(NodeSetupState.ConfirmKey("SHA256:one", "ssh-ed25519", true), setup.state.value)
        assertEquals(emptyList<NodeInstallRequest>(), server.requests)

        setup.confirm(login(), russian = true)
        val sent = server.requests.single()
        assertEquals("203.0.113.7", sent.host)
        assertEquals("SHA256:one", sent.fingerprint)
        assertFalse(sent.allowClassical)
        assertNull(sent.nodePort)
        assertEquals("anna", sent.user)
        assertTrue(sent.keepMessages && sent.russian)

        server.listener!!.onStep(NodeInstallStep.DOWNLOAD)
        assertEquals(NodeSetupState.Installing(NodeInstallStep.DOWNLOAD), setup.state.value)
        server.ready()
        assertEquals(listOf(TEST_NODE_LINK), added)
        assertEquals(TEST_NODE_LINK, (setup.state.value as NodeSetupState.Ready).node.saved)
        // A step told late does not take the result back.
        server.listener!!.onStep(NodeInstallStep.FIREWALL)
        assertTrue(setup.state.value is NodeSetupState.Ready)
        assertEquals(emptyList<NodeSetupState>(), unseen)
    }

    @Test
    fun a_refusal_keeps_the_form_and_the_confirmed_key() {
        install()
        server.fail(NodeInstallException.WrongPassword())
        assertEquals(NodeSetupState.Form(NodeSetupProblem.WRONG_PASSWORD), setup.state.value)
        assertEquals(" 203.0.113.7 ", setup.place.value.host)

        setup.submit(login(), russian = true)
        assertEquals("the same server is not asked about twice", 1, server.keysAsked.size)
        assertEquals(2, server.requests.size)
        server.fail(NodeInstallException.WrongPassword())

        // Another server is another key.
        setup.edit(setup.place.value.copy(host = "198.51.100.2"))
        setup.submit(login(), russian = true)
        assertEquals(2, server.keysAsked.size)
        assertEquals(2, server.requests.size)
    }

    @Test
    fun a_changed_key_is_never_taken_by_itself() {
        install()
        server.fail(NodeInstallException.HostKeyChanged())
        assertEquals(NodeSetupState.Form(NodeSetupProblem.HOST_KEY_CHANGED), setup.state.value)
        // "Continue" still expects the key confirmed before.
        setup.submit(login(), russian = true)
        assertEquals("SHA256:one", server.requests.last().fingerprint)
        server.fail(NodeInstallException.HostKeyChanged())

        server.keyAnswer = { NodeServerKey("SHA256:two", "ssh-ed25519", "kex", true) }
        setup.checkAgain()
        assertEquals("SHA256:two", (setup.state.value as NodeSetupState.ConfirmKey).fingerprint)
        assertEquals(2, server.requests.size)
    }

    @Test
    fun an_old_server_needs_the_persons_word() {
        server.keyAnswer = { classical ->
            if (!classical) throw NodeInstallException.NoPostQuantum()
            NodeServerKey("SHA256:old", "ssh-ed25519", "curve25519", false)
        }
        setup.submit(login(), russian = true)
        assertEquals(NodeSetupState.OldServer, setup.state.value)
        setup.confirm(login(), russian = true)
        assertEquals(emptyList<NodeInstallRequest>(), server.requests)

        setup.allowOldServer(login())
        setup.confirm(login(), russian = true)
        assertTrue(server.requests.single().allowClassical)
        server.ready()
        assertTrue((setup.state.value as NodeSetupState.Ready).node.passwordExposed)
    }

    private fun key(sudo: String? = null) = NodeSetupLogin("anna", NodeServerLogin.Key("key", null), sudo)

    private fun oldServer() {
        server.keyAnswer = { classical ->
            if (!classical) throw NodeInstallException.NoPostQuantum()
            NodeServerKey("SHA256:old", "ssh-ed25519", "curve25519", false)
        }
    }

    /** Agrees to an old server for [first], is refused, then sends [second] and expects both questions anew. */
    private fun asksAgain(first: NodeSetupLogin, second: NodeSetupLogin) {
        oldServer()
        setup.submit(first, russian = true)
        setup.allowOldServer(first)
        setup.confirm(first, russian = true)
        server.fail(NodeInstallException.SudoPasswordNeeded())
        setup.submit(first, russian = true)
        assertEquals("the same login needs no second question", 2, server.requests.size)
        server.fail(NodeInstallException.SudoPasswordNeeded())

        setup.submit(second, russian = true)
        assertEquals("a password went over the old exchange unasked", 2, server.requests.size)
        assertEquals(NodeSetupState.OldServer, setup.state.value)
        setup.allowOldServer(second)
        assertTrue(setup.state.value is NodeSetupState.ConfirmKey)
        assertEquals(2, server.requests.size)
        setup.confirm(second, russian = true)
        assertEquals(3, server.requests.size)
        server.ready()
        assertTrue((setup.state.value as NodeSetupState.Ready).node.passwordExposed)
    }

    @Test
    fun a_word_given_for_a_key_does_not_cover_a_password() = asksAgain(key(), login())

    @Test
    fun a_word_given_for_a_key_does_not_cover_a_sudo_password() = asksAgain(key(), key(sudo = SECRET))

    @Test
    fun a_post_quantum_server_is_confirmed_for_any_login() {
        setup.submit(key(), russian = true)
        setup.confirm(key(), russian = true)
        server.fail(NodeInstallException.KeyRejected())
        setup.submit(login(), russian = true)
        server.fail(NodeInstallException.WrongPassword())
        setup.submit(key(sudo = SECRET), russian = true)
        assertEquals(3, server.requests.size)
        assertEquals(1, server.keysAsked.size)
        server.ready()
        assertFalse((setup.state.value as NodeSetupState.Ready).node.passwordExposed)
    }

    /** The login may change between the question and "Install". */
    @Test
    fun a_password_that_comes_with_the_answer_is_asked_about_too() {
        oldServer()
        setup.submit(key(), russian = true)
        setup.allowOldServer(key())
        setup.confirm(login(), russian = true)
        assertEquals(emptyList<NodeInstallRequest>(), server.requests)
        assertEquals(NodeSetupState.OldServer, setup.state.value)
    }

    @Test
    fun a_key_alone_exposes_no_password_and_a_sudo_password_does() {
        for ((login, exposed) in listOf(key() to false, key(sudo = SECRET) to true)) {
            oldServer()
            server.outcome = CompletableDeferred()
            setup.submit(login, russian = true)
            setup.allowOldServer(login)
            setup.confirm(login, russian = true)
            server.ready()
            assertEquals(exposed, (setup.state.value as NodeSetupState.Ready).node.passwordExposed)
            setup.finish()
        }
    }

    /** A server checked anew, or another port of it, starts without the word given before. */
    @Test
    fun a_word_for_a_password_is_not_carried_to_another_check() {
        oldServer()
        setup.submit(login(), russian = true)
        setup.allowOldServer(login())
        setup.confirm(login(), russian = true)
        server.fail(NodeInstallException.WrongPassword())
        setup.checkAgain()
        assertEquals(NodeSetupState.OldServer, setup.state.value)
        setup.allowOldServer(login())
        setup.confirm(login(), russian = true)
        server.fail(NodeInstallException.WrongPassword())
        setup.edit(setup.place.value.copy(port = "2222"))
        setup.submit(login(), russian = true)
        assertEquals(NodeSetupState.OldServer, setup.state.value)
        assertEquals(2, server.requests.size)
    }

    @Test
    fun a_node_at_another_address_waits_for_an_answer() {
        install()
        server.otherAddress()
        assertEquals(NodeSetupState.OtherAddress(listOf("node.example.org")), setup.state.value)
        setup.left()
        setup.entered()
        assertEquals(NodeSetupState.OtherAddress(listOf("node.example.org")), setup.state.value)
        assertEquals("added without an answer", emptyList<String>(), added)

        setup.answer(mine = false)
        assertEquals(NodeSetupState.Form(), setup.state.value)
        setup.answer(mine = true)
        assertEquals("a refused node came back", emptyList<String>(), added)
    }

    @Test
    fun a_node_at_another_address_is_added_on_yes() {
        install()
        server.otherAddress()
        setup.answer(mine = true)
        assertEquals(listOf(TEST_NODE_LINK), added)
        assertTrue((setup.state.value as NodeSetupState.Ready).node.already)
    }

    @Test
    fun a_link_the_app_cannot_read_is_not_added() {
        install()
        server.ready("min://contact?x=1")
        assertEquals(NodeSetupState.Form(NodeSetupProblem.BAD_ANSWER), setup.state.value)
        assertEquals(emptyList<String>(), added)
    }

    @Test
    fun a_stop_says_what_is_left_on_the_server() {
        install()
        server.listener!!.onStep(NodeInstallStep.LOGIN)
        setup.stop()
        assertEquals(NodeSetupState.Form(stopped = NodeSetupState.Stopped.NOTHING_DONE), setup.state.value)

        server.outcome = CompletableDeferred()
        setup.submit(login(), russian = true)
        server.listener!!.onStep(NodeInstallStep.DOWNLOAD)
        setup.stop()
        assertEquals(NodeSetupState.Form(stopped = NodeSetupState.Stopped.MAY_FINISH), setup.state.value)
        assertEquals(2, server.cancelled)
    }

    @Test
    fun an_installation_outlives_its_screen_and_a_question_does_not() {
        setup.submit(login(), russian = true)
        setup.left()
        assertEquals(NodeSetupState.Form(), setup.state.value)

        setup.entered()
        install()
        setup.left()
        assertTrue(setup.state.value is NodeSetupState.Installing)
        server.ready()
        assertEquals(listOf(TEST_NODE_LINK), added)
        assertTrue(unseen.single() is NodeSetupState.Ready)
    }

    @Test
    fun a_failure_unseen_is_there_when_the_screen_opens() {
        install()
        setup.left()
        server.fail(NodeInstallException.NoRelease())
        assertEquals(NodeSetupState.Form(NodeSetupProblem.NO_RELEASE), unseen.single())
        setup.entered()
        assertEquals(NodeSetupState.Form(NodeSetupProblem.NO_RELEASE), setup.state.value)
        setup.left()
        assertEquals("a failure seen is over", NodeSetupState.Form(), setup.state.value)

        setup.entered()
        setup.submit(login(), russian = true)
        assertTrue("a new form sends the login unasked", setup.state.value is NodeSetupState.ConfirmKey)
    }

    /** Every error of the FFI has a wording of its own; two are not failures. */
    @Test
    fun every_error_is_told_apart() {
        val errors = NodeInstallException::class.java.declaredClasses
            .filter { NodeInstallException::class.java.isAssignableFrom(it) }
            .map { it.getDeclaredConstructor().newInstance() as NodeInstallException }
        assertEquals(26, errors.size)
        val failures = errors.filter { it !is NodeInstallException.Cancelled && it !is NodeInstallException.NoPostQuantum }
        assertEquals(NodeSetupProblem.entries.toSet(), failures.map(::nodeSetupProblem).toSet())
        assertEquals(NodeSetupProblem.entries.size, failures.size)
    }

    /** Neither the login nor a secret stays in memory of [NodeSetup] once the installer has them. */
    @Test
    fun the_login_is_gone_with_the_installation() {
        val seen = mutableListOf<Int>()
        fun check(where: String) {
            val strings = stringsUnder(setup)
            seen += strings.size
            assertTrue("$where: the walk does not see the address", strings.any { "203.0.113.7" in it })
            assertEquals(where, emptyList<String>(), strings.filter { SECRET in it || it == "anna" })
        }
        setup.submit(login(), russian = true)
        check("the key is asked")
        setup.confirm(login(), russian = true)
        server.fail(NodeInstallException.WrongPassword())
        check("refused")
        setup.submit(login(), russian = true)
        server.otherAddress()
        check("the question")
        setup.answer(mine = true)
        check("ready")
        assertFalse("a secret in the link", added.any { SECRET in it || "anna" in it })
        assertEquals(4, seen.size)
    }

    @Test
    fun the_same_node_is_not_saved_twice() {
        val named = "$TEST_NODE_LINK&n=Kolya"
        assertEquals(named, savedNodeOf(listOf("198.51.100.2:443", named), TEST_NODE_LINK))
        assertNull(savedNodeOf(listOf("203.0.113.7:24123"), TEST_NODE_LINK))
        assertNull(savedNodeOf(listOf(named.replace("24123", "443")), TEST_NODE_LINK))
    }

    /** The note "nothing to install yet" is there exactly while the installer has nothing to download. */
    @Test
    fun the_release_flag_agrees_with_the_installer() {
        val script = generateSequence(File("").absoluteFile) { it.parentFile }
            .map { File(it, "deploy/install.sh") }.first { it.isFile }.readText()
        val defaults = Regex("""^RELEASE_(URL|KEY)="\$\{MIN_NODE_\1-(.*)\}"$""", RegexOption.MULTILINE)
            .findAll(script).map { it.groupValues[2] }.toList()
        assertEquals("the installer's defaults are not where they were", 2, defaults.size)
        assertEquals(defaults.all { it.isNotEmpty() }, NODE_RELEASE_PUBLISHED)
    }

    /** Every string reachable from [root] through the app's own objects, flows and collections. */
    private fun stringsUnder(root: Any): List<String> {
        val seen = IdentityHashMap<Any, Unit>()
        val found = mutableListOf<String>()
        val queue = ArrayDeque(listOf(root))
        while (queue.isNotEmpty()) {
            val o = queue.removeFirst()
            if (o is String) found += o
            if (o === server || o === this || seen.put(o, Unit) != null) continue
            when (o) {
                is StateFlow<*> -> o.value?.let(queue::add)
                is Collection<*> -> queue.addAll(o.filterNotNull())
                else -> {
                    generateSequence<Class<*>>(o.javaClass) { it.superclass }.filter(::isOurs).flatMap { it.declaredFields.asSequence() }
                        .filterNot { Modifier.isStatic(it.modifiers) || it.type.isPrimitive }
                        .forEach { field ->
                            field.isAccessible = true
                            field.get(o)?.let(queue::add)
                        }
                }
            }
        }
        return found
    }

    private fun isOurs(c: Class<*>) = c.name.startsWith("org.min.") || c.name.startsWith("uniffi.")

    private companion object {
        const val SECRET = "correct-horse-7"
    }
}
