// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import org.min.android.MinApp
import org.min.android.R
import org.min.android.uri.NodeUri
import org.min.android.uri.nodeEndpointOf
import org.min.android.uri.nodeKeyOf
import timber.log.Timber
import uniffi.min_ffi.InstalledNode
import uniffi.min_ffi.NodeAdvice
import uniffi.min_ffi.NodeInstallException
import uniffi.min_ffi.NodeInstallListener
import uniffi.min_ffi.NodeInstallOutcome
import uniffi.min_ffi.NodeInstallRequest
import uniffi.min_ffi.NodeInstallStep
import uniffi.min_ffi.NodeInstaller
import uniffi.min_ffi.NodeInstallerInterface
import uniffi.min_ffi.NodeServerKey
import uniffi.min_ffi.NodeServerLogin
import uniffi.min_ffi.nodeServerKey

/**
 * TASK-877: whether `deploy/install.sh` has a signed release to download.
 * While it has none, every installation ends in [NodeSetupProblem.NO_RELEASE],
 * and the form says so before anything is typed. `NodeReleaseFlagTest` compares
 * this with the script, so the first release cannot forget it.
 */
const val NODE_RELEASE_PUBLISHED = false

/** The port `sshd` listens on unless its owner moved it. */
const val SSH_PORT = 22

/**
 * Where a node goes and what it does. Kept in memory while the person corrects
 * the form; how to log in is deliberately not here (see `NodeLoginInput`).
 */
data class NodeSetupPlace(
    val host: String = "",
    val port: String = SSH_PORT.toString(),
    /** The node's own port; blank — the installer picks one. */
    val nodePort: String = "",
    val keepMessages: Boolean = true,
)

/** How to log in. Without `toString` of its fields: they are secrets. */
class NodeSetupLogin(val user: String, val login: NodeServerLogin, val sudoPassword: String?) {
    val byKey: Boolean get() = login is NodeServerLogin.Key

    /** A password goes to the server: to log in or for `sudo`. A key and its passphrase do not. */
    val sendsPassword: Boolean get() = !byKey || sudoPassword != null
}

/** Why a node was not installed, for the app to word. */
enum class NodeSetupProblem {
    BAD_REQUEST, UNREACHABLE, NOT_SSH, HOST_KEY_CHANGED, WRONG_PASSWORD, PASSWORD_LOGIN_OFF, KEY_REJECTED,
    KEY_UNREADABLE, KEY_NEEDS_PASSPHRASE, MORE_AUTH_NEEDED, PASSWORD_EXPIRED, SUDO_PASSWORD_NEEDED,
    SUDO_WRONG_PASSWORD, SUDO_REFUSED, UNSUPPORTED, NO_RELEASE, DOWNLOAD_FAILED, BAD_RELEASE,
    NODE_DID_NOT_START, BUSY, INSTALL_FAILED, DISCONNECTED, TIMED_OUT, BAD_ANSWER,
}

/** Where the setup of a node stands. No state holds a login, a password or a key. */
sealed interface NodeSetupState {
    /** The form: why the last try failed, or that the person stopped it. */
    data class Form(val problem: NodeSetupProblem? = null, val stopped: Stopped? = null) : NodeSetupState

    /** The server's key is being asked for; nothing of the person's is sent. */
    data object Checking : NodeSetupState

    /** The server has no post-quantum key exchange; the person decides. */
    data object OldServer : NodeSetupState

    /** The server's key, for the person to compare. */
    data class ConfirmKey(val fingerprint: String, val algorithm: String, val postQuantum: Boolean) : NodeSetupState

    data class Installing(val step: NodeInstallStep, val stopping: Boolean = false) : NodeSetupState

    /** A node was there before and answers at [hosts]; not saved without the person's word. */
    data class OtherAddress(val hosts: List<String>) : NodeSetupState

    data class Ready(val node: SetUpNode) : NodeSetupState

    /** What a stopped installation left on the server. */
    enum class Stopped {
        /** Nothing had been started there. */
        NOTHING_DONE,

        /** The installer may run already, and then it runs to its end. */
        MAY_FINISH,
    }
}

/** An installed node, saved and switched on. */
data class SetUpNode(
    /** The entry in the node list. */
    val saved: String,
    val already: Boolean,
    val keepsMessages: Boolean?,
    val advice: List<NodeAdvice>,
    /** Whether commands on the server need no `sudo`. */
    val asRoot: Boolean,
    val byKey: Boolean,
    /** The SSH port the phone itself came in by. */
    val sshPort: Int,
    /** A password, to log in or for `sudo`, went over a classical key exchange. */
    val passwordExposed: Boolean,
)

/** The FFI behind [NodeSetup]; a seam for tests. */
interface NodeSetupServer {
    /** The key of the server; sends neither a login nor a password. */
    suspend fun key(host: String, port: UShort, allowClassical: Boolean): NodeServerKey

    /** One attempt to install. */
    fun installer(): NodeInstallerInterface
}

private object SshNodeSetupServer : NodeSetupServer {
    override suspend fun key(host: String, port: UShort, allowClassical: Boolean) =
        nodeServerKey(host, port, allowClassical)

    override fun installer(): NodeInstallerInterface = NodeInstaller()
}

/**
 * TASK-877: puts a node on the person's own server. Lives with
 * [NodeViewModel], so an installation outlives its screen, and the finished
 * node is added even when nobody looks. How to log in is held only by the
 * coroutine that installs and is gone with it.
 */
class NodeSetup internal constructor(
    private val scope: CoroutineScope,
    /** Saves a link and dials it as one from a QR; returns the entry in the list. */
    private val add: (String) -> String,
    /** An installation ended while its screen was closed. */
    private val onUnseenEnd: (NodeSetupState) -> Unit = {},
    private val server: NodeSetupServer = SshNodeSetupServer,
) {
    /** The server whose key the person has confirmed. */
    private class Confirmed(
        val host: String,
        val port: UShort,
        val fingerprint: String,
        val classical: Boolean,
        /** The person agreed to a classical exchange knowing that a password goes over it. */
        val forPassword: Boolean,
    ) {
        /** Whether [login] exposes nothing the person has not agreed to. */
        fun covers(login: NodeSetupLogin) = !classical || forPassword || !login.sendsPassword
    }

    /** What [NodeSetupState.OtherAddress] waits to save. */
    private class Pending(val node: InstalledNode, val finish: (InstalledNode) -> NodeSetupState)

    private val _state = MutableStateFlow<NodeSetupState>(NodeSetupState.Form())
    val state: StateFlow<NodeSetupState> = _state.asStateFlow()

    private val _place = MutableStateFlow(NodeSetupPlace())
    val place: StateFlow<NodeSetupPlace> = _place.asStateFlow()

    /** The setup screen is open. */
    private var onScreen = false
    private var confirmed: Confirmed? = null
    private var pending: Pending? = null
    private var installer: NodeInstallerInterface? = null
    private var job: Job? = null

    fun edit(place: NodeSetupPlace) {
        _place.value = place
    }

    /**
     * The form is sent: install at once if the key of this very server is
     * confirmed already for such a login, else ask for it first.
     */
    fun submit(login: NodeSetupLogin, russian: Boolean) {
        if (_state.value !is NodeSetupState.Form) return
        val (host, port) = target() ?: return
        val known = confirmed?.takeIf { it.host == host && it.port == port && it.covers(login) }
        if (known != null) install(known, login, russian) else ask()
    }

    /** The person has seen [NodeSetupState.ConfirmKey] and goes on. */
    fun confirm(login: NodeSetupLogin, russian: Boolean) {
        if (_state.value !is NodeSetupState.ConfirmKey) return
        val known = confirmed ?: return
        if (known.covers(login)) install(known, login, russian) else ask()
    }

    /** The person accepts a server without a post-quantum key exchange, for a [login] like this one. */
    fun allowOldServer(login: NodeSetupLogin) {
        if (_state.value == NodeSetupState.OldServer) ask(allowClassical = true, forPassword = login.sendsPassword)
    }

    /** Asks for the server's key anew: the person says the server was set up again. */
    fun checkAgain() {
        if (_state.value is NodeSetupState.Form) ask()
    }

    /** Back to the form from a question or from the check of the key. */
    fun backToForm() {
        when (_state.value) {
            NodeSetupState.Checking -> job?.cancel()
            NodeSetupState.OldServer, is NodeSetupState.ConfirmKey -> confirmed = null
            else -> return
        }
        _state.value = NodeSetupState.Form()
    }

    /** Closes the connection; the state follows when the installer has answered. */
    fun stop() {
        _state.update { if (it is NodeSetupState.Installing) it.copy(stopping = true) else it }
        installer?.cancel()
    }

    /** The person's answer to [NodeSetupState.OtherAddress]. */
    fun answer(mine: Boolean) {
        val held = pending ?: return
        pending = null
        if (mine) _state.value = held.finish(held.node) else finish()
    }

    /** The result is read; the next setup starts from an empty form. */
    fun finish() {
        pending = null
        confirmed = null
        _place.value = NodeSetupPlace()
        _state.value = NodeSetupState.Form()
    }

    fun entered() {
        onScreen = true
    }

    /** The screen is closed. Only an installation and its result outlive it. */
    fun left() {
        onScreen = false
        backToForm()
        if (_state.value is NodeSetupState.Form) {
            // A form opened anew checks the server anew, as it says.
            confirmed = null
            _state.value = NodeSetupState.Form()
        }
    }

    private fun target(): Pair<String, UShort>? {
        val host = _place.value.host.trim()
        val port = _place.value.port.trim().toUShortOrNull() ?: return null
        return host to port
    }

    private fun ask(allowClassical: Boolean = false, forPassword: Boolean = false) {
        val (host, port) = target() ?: return
        confirmed = null
        _state.value = NodeSetupState.Checking
        job = scope.launch {
            _state.value = try {
                val key = server.key(host, port, allowClassical)
                confirmed = Confirmed(host, port, key.fingerprint, classical = !key.postQuantum, forPassword = forPassword)
                NodeSetupState.ConfirmKey(key.fingerprint, key.algorithm, key.postQuantum)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                failed(e, NodeInstallStep.CONNECT)
            }
        }
    }

    private fun install(at: Confirmed, login: NodeSetupLogin, russian: Boolean) {
        val place = _place.value
        val attempt = server.installer()
        installer = attempt
        _state.value = NodeSetupState.Installing(NodeInstallStep.CONNECT)
        job = scope.launch {
            val listener = object : NodeInstallListener {
                // Comes on a thread of the FFI, and may come after the end.
                override fun onStep(step: NodeInstallStep) {
                    _state.update { if (it is NodeSetupState.Installing && installer === attempt) it.copy(step = step) else it }
                }
            }
            val request = NodeInstallRequest(
                host = at.host,
                port = at.port,
                allowClassical = at.classical,
                fingerprint = at.fingerprint,
                user = login.user,
                login = login.login,
                sudoPassword = login.sudoPassword,
                keepMessages = place.keepMessages,
                russian = russian,
                nodePort = place.nodePort.trim().toUShortOrNull(),
            )
            val asRoot = login.user == ROOT
            val byKey = login.byKey
            // A Boolean of its own: `done` may wait for an answer and must not hold the login.
            val passwordExposed = at.classical && login.sendsPassword
            val done = { node: InstalledNode ->
                NodeSetupState.Ready(
                    SetUpNode(
                        saved = add(node.link),
                        already = node.already,
                        keepsMessages = node.keepsMessages,
                        advice = node.advice,
                        asRoot = asRoot,
                        byKey = byKey,
                        sshPort = at.port.toInt(),
                        passwordExposed = passwordExposed,
                    ),
                )
            }
            val end = try {
                when (val outcome = attempt.run(request, listener)) {
                    is NodeInstallOutcome.Ready -> if (addable(outcome.node)) done(outcome.node) else BROKEN_LINK
                    is NodeInstallOutcome.OtherAddress -> if (addable(outcome.node)) {
                        pending = Pending(outcome.node, done)
                        NodeSetupState.OtherAddress(outcome.hosts)
                    } else {
                        BROKEN_LINK
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                failed(e, (_state.value as? NodeSetupState.Installing)?.step ?: NodeInstallStep.CONNECT)
            }
            installer = null
            job = null
            _state.value = end
            if (!onScreen) onUnseenEnd(end)
        }
    }

    private fun addable(node: InstalledNode) = NodeUri.parse(node.link) != null

    private fun failed(e: Exception, reached: NodeInstallStep): NodeSetupState {
        if (e is NodeInstallException.Cancelled) {
            val started = reached >= NodeInstallStep.PREPARE
            return NodeSetupState.Form(
                stopped = if (started) NodeSetupState.Stopped.MAY_FINISH else NodeSetupState.Stopped.NOTHING_DONE,
            )
        }
        if (e is NodeInstallException.NoPostQuantum) {
            confirmed = null
            return NodeSetupState.OldServer
        }
        val problem = nodeSetupProblem(e)
        // A kind only: neither the address nor the exception's text.
        Timber.w("node setup failed: %s", problem)
        return NodeSetupState.Form(problem)
    }

    private companion object {
        const val ROOT = "root"
        val BROKEN_LINK = NodeSetupState.Form(NodeSetupProblem.BAD_ANSWER)
    }
}

/** The kind of [e]; what is not the installer's own word is [NodeSetupProblem.INSTALL_FAILED]. */
internal fun nodeSetupProblem(e: Exception): NodeSetupProblem = when (e) {
    is NodeInstallException.BadRequest -> NodeSetupProblem.BAD_REQUEST
    is NodeInstallException.Unreachable -> NodeSetupProblem.UNREACHABLE
    is NodeInstallException.NotSsh -> NodeSetupProblem.NOT_SSH
    is NodeInstallException.HostKeyChanged -> NodeSetupProblem.HOST_KEY_CHANGED
    is NodeInstallException.WrongPassword -> NodeSetupProblem.WRONG_PASSWORD
    is NodeInstallException.PasswordLoginOff -> NodeSetupProblem.PASSWORD_LOGIN_OFF
    is NodeInstallException.KeyRejected -> NodeSetupProblem.KEY_REJECTED
    is NodeInstallException.KeyUnreadable -> NodeSetupProblem.KEY_UNREADABLE
    is NodeInstallException.KeyNeedsPassphrase -> NodeSetupProblem.KEY_NEEDS_PASSPHRASE
    is NodeInstallException.MoreAuthNeeded -> NodeSetupProblem.MORE_AUTH_NEEDED
    is NodeInstallException.PasswordExpired -> NodeSetupProblem.PASSWORD_EXPIRED
    is NodeInstallException.SudoPasswordNeeded -> NodeSetupProblem.SUDO_PASSWORD_NEEDED
    is NodeInstallException.SudoWrongPassword -> NodeSetupProblem.SUDO_WRONG_PASSWORD
    is NodeInstallException.SudoRefused -> NodeSetupProblem.SUDO_REFUSED
    is NodeInstallException.Unsupported -> NodeSetupProblem.UNSUPPORTED
    is NodeInstallException.NoRelease -> NodeSetupProblem.NO_RELEASE
    is NodeInstallException.DownloadFailed -> NodeSetupProblem.DOWNLOAD_FAILED
    is NodeInstallException.BadRelease -> NodeSetupProblem.BAD_RELEASE
    is NodeInstallException.NodeDidNotStart -> NodeSetupProblem.NODE_DID_NOT_START
    is NodeInstallException.Busy -> NodeSetupProblem.BUSY
    is NodeInstallException.Disconnected -> NodeSetupProblem.DISCONNECTED
    is NodeInstallException.TimedOut -> NodeSetupProblem.TIMED_OUT
    is NodeInstallException.BadAnswer -> NodeSetupProblem.BAD_ANSWER
    else -> NodeSetupProblem.INSTALL_FAILED
}

/**
 * The entry of [nodes] that is the node of [link] already — the same key at
 * the same address, whatever name the person gave it — or null.
 */
internal fun savedNodeOf(nodes: List<String>, link: String): String? {
    val key = nodeKeyOf(link)
    val endpoint = nodeEndpointOf(link)
    return nodes.firstOrNull { it == link || (key != null && nodeKeyOf(it) == key && nodeEndpointOf(it) == endpoint) }
}

/** Says how an installation ended while its screen was closed; a stop is no news. */
internal fun MinApp.noticeOf(end: NodeSetupState) {
    when {
        end is NodeSetupState.Ready -> notice(R.string.node_setup_unseen_ready)
        end is NodeSetupState.OtherAddress -> notice(R.string.node_setup_unseen_question)
        end is NodeSetupState.Form && end.problem == null -> Unit
        else -> notice(R.string.node_setup_unseen_failed)
    }
}
