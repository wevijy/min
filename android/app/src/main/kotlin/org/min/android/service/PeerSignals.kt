// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.MinApp
import org.min.android.R
import org.min.android.coroutine.launchFfi
import org.min.android.di.AppContainer
import org.min.android.policy.screenPolicyResendDue
import org.min.android.policy.typingMarkerLeaves
import org.min.android.store.ContactStore
import timber.log.Timber

/**
 * Per-peer signals of [NodeViewModel] (TASK-323, the row-K pattern): what
 * travels to a 1:1 peer besides message bodies. The open chat (typing
 * markers, the screen policy, our avatar, the screenshot notice), read
 * receipts and reactions, contact resolution, and the secure session
 * (establish, reset, the desync prompt). The state they change is the view
 * model's [NodeUiState].
 */
class PeerSignals internal constructor(
    private val app: MinApp,
    private val scope: CoroutineScope,
    private val state: MutableStateFlow<NodeUiState>,
    private val contactStore: ContactStore,
) {
    // MSGR-TYPING: per-peer last-send time for send-side debounce.
    private val lastTypingSentMs = mutableMapOf<String, Long>()
    // SCRSEC-2 A: dest-hash of the currently open 1:1 chat (set from ChatScreen).
    // Used to re-send the screen policy on AnnounceReceived if the
    // first send on chat open was dropped by a path miss (advisor#4 robustness).
    internal var activeChatPeer: String? = null
    // TASK-346: the policy already went again on an announce since the chat opened.
    private var policyResentSinceOpen = false

    /**
     * A-S1-S4b: reset a desynchronized MLS session with the peer (by Reset
     * in the desync dialog). The FFI [NodeApi.resetRatchet] deletes the persisted
     * `mls_state` by credential key; a new handshake is started
     * automatically on the next send (`establishSecureSession`).
     * Closes the prompt; TASK-502 (4): a reset the node did not take says so
     * ([refusalNotice]) instead of closing it silently.
     */
    fun resetRatchet(peerCredentialPkHex: String) {
        dismissDesync()
        val binder = AppContainer.binder.value
        if (binder == null) {
            state.update { it.copy(error = R.string.err_service_connecting) }
            return
        }
        scope.launch(Dispatchers.IO) {
            runCatching { binder.nodeRepository.resetRatchet(peerCredentialPkHex) }
                .onFailure { e ->
                    Timber.w(e, "resetRatchet failed")
                    state.update { it.copy(error = refusalNotice(e, R.string.err_reset_session_failed)) }
                }
        }
    }

    /**
     * TASK-361: ask the peer for a pair bug report. Returns the pair code
     * the asker's own report is exported under, or null when the request
     * did not go (the node is not running).
     */
    suspend fun askBugReport(peerHashHex: String): ByteArray? =
        withContext(Dispatchers.IO) {
            runCatching { app.nodeRepository.sendDiagPair(peerHashHex) }
                .onFailure { Timber.w(it, "sendDiagPair failed") }
                .getOrNull()
        }

    /** TASK-361: close the pair bug-report prompt. */
    fun dismissDiagPair() {
        state.update { it.copy(diagPairAsk = null) }
    }

    /** A-S1-S4b: close the desync prompt without resetting the session. */
    fun dismissDesync() {
        state.update { it.copy(desyncPrompt = null) }
    }

    /**
     * MSGR-TYPING: ping the peer with a typing marker, with a send-side debounce.
     * Called from ChatScreen on every onValueChange(draft); sends a
     * marker no more often than [TYPING_SEND_DEBOUNCE_MS]. Fire-and-forget; a failure is
     * silently dropped (NotRunning / no path = typing is invisible).
     */
    fun sendTyping(peerHashHex: String) {
        val now = System.currentTimeMillis()
        val last = lastTypingSentMs[peerHashHex] ?: 0L
        // Unit 14: the "don't show typing" toggle. The gate sits here, not in core —
        // like read receipts: not sending is more reliable than sending and
        // asking the recipient not to show it. The decision is a pure function, so that
        // both arms of the measurement count as a test, not as eyeballing on a device.
        if (!typingMarkerLeaves(
                enabled = app.sendTypingMarkers,
                nowMs = now,
                lastSentMs = last,
                debounceMs = TYPING_SEND_DEBOUNCE_MS,
            )
        ) {
            return
        }
        lastTypingSentMs[peerHashHex] = now
        // TASK-553: resolved in the FFI job, not on the keystroke's thread.
        scope.launchFfi("sendTyping") { app.nodeRepository.sendTyping(peerHashHex) }
    }

    /**
     * SCRSEC-2 A: ChatScreen opened. We remember the active peer (for the
     * announce-resend) and immediately send it the current state of toggle A. If there is no path
     * — silent drop in node.rs; the resend arrives on AnnounceReceived.
     */
    fun onChatOpened(peerHashHex: String) {
        activeChatPeer = peerHashHex
        AppContainer.setOpenChat(peerHashHex)
        policyResentSinceOpen = false
        // SCRSEC-2 fail-secure (advisor#1): pull the PERSISTENT policy of the peer
        // into the reactive set. History may not contain the peer (the policy
        // arrives on chat open, before any message exchange), or be cut by
        // HISTORY_LIMIT ⇒ history hydration would skip it, and the screen would open
        // UNPROTECTED until the live re-send. The set is the source for revocation (live
        // min:noss=false removes it from both the set and the persisted store), so this is correct.
        if (contactStore.peerNoScreenshot(peerHashHex)) {
            state.update { it.copy(noScreenshotPeers = it.noScreenshotPeers + peerHashHex) }
        }
        // FWD-POLICY: the same reasoning as above — until a live packet the decision
        // is made from the persisted flag.
        if (contactStore.peerNoForward(peerHashHex)) {
            state.update { it.copy(noForwardPeers = it.noForwardPeers + peerHashHex) }
        }
        sendScreenPolicyTo(peerHashHex)
        sendMyAvatarTo(peerHashHex)
    }

    /**
     * SCRSEC-2 A: the peer's announce brings a path, so the policy that may
     * have been dropped on chat open goes again — once ([screenPolicyResendDue]).
     */
    internal fun onPeerAnnounced(peerHashHex: String) {
        if (!screenPolicyResendDue(peerHashHex, activeChatPeer, policyResentSinceOpen)) return
        policyResentSinceOpen = true
        sendScreenPolicyTo(peerHashHex)
    }

    /** SCRSEC-2 A: ChatScreen closed — clear the active peer. */
    fun onChatClosed(peerHashHex: String) {
        if (activeChatPeer == peerHashHex) activeChatPeer = null
        if (AppContainer.openChat.value == peerHashHex) AppContainer.setOpenChat(null)
    }

    /**
     * SCRSEC-2 A: send the peer the current state of toggle A ([MinApp.askNoScreenshot]).
     * `true` ⇒ we ask its Min to set FLAG_SECURE on the screen of our chat;
     * `false` ⇒ clear it. HIT-only opportunistic; failure silently dropped.
     */
    internal fun sendScreenPolicyTo(peerHashHex: String) {
        val ask = app.askNoScreenshot
        // FWD-POLICY (unit 15): the second flag travels in the SAME packet — the policy
        // of the chat is one, and two packets on every chat open would cost twice
        // as much for nothing.
        val askNoFwd = app.askNoForward
        // TASK-560: the repository is resolved inside the FFI job — its first
        // access builds the node (Keystore DEK + a synchronous FFI constructor),
        // which has no place on the main thread of a chat opening.
        scope.launchFfi("sendScreenPolicy") {
            app.nodeRepository.sendScreenPolicy(peerHashHex, ask, askNoFwd)
        }
    }

    /**
     * MSGR-PROFILE (unit 16): send the peer our own micro-avatar when the chat opens
     * (the same point as the chat policy). If there is no photo, we send nothing:
     * an empty avatar and no avatar are one state, and there is no reason to build
     * a packet for it. The node itself drops an over-limit payload (a loud warn),
     * but the bytes arrive here already compressed under the same limit.
     */
    private fun sendMyAvatarTo(peerHashHex: String) {
        val bytes = app.myAvatarBytes() ?: return
        scope.launchFfi("sendAvatar") { app.nodeRepository.sendAvatar(peerHashHex, bytes) }
    }

    /**
     * SCRSEC-2 M3: notify the peer that I took a screenshot of our chat
     * (`min:ss_taken`). Called from ChatScreen via ScreenCaptureCallback.
     * HIT-only opportunistic; failure silently dropped.
     */
    fun sendScreenshotTaken(peerHashHex: String) {
        scope.launchFfi("sendScreenshotTaken") {
            app.nodeRepository.sendScreenshotTaken(peerHashHex)
        }
    }

    // TASK-418: when a receipt goes; the setting is its gate. TASK-427: the read mark goes always.
    private val readReceipts = ReadReceiptTrigger(enabled = { app.sendReadReceipts }, send = ::markChatRead)

    /** TASK-418: the chat with [peerHashHex] is on screen (opened, or the app resumed on it). */
    fun onChatVisible(peerHashHex: String) = readReceipts.onChatVisible(peerHashHex)

    /** TASK-418: the chat with [peerHashHex] left the screen. */
    fun onChatHidden(peerHashHex: String) = readReceipts.onChatHidden(peerHashHex)

    /**
     * TASK-515 (6): whether a message from [peerHashHex] counts as read the
     * moment it arrives — its chat is on screen, as for the read mark
     * ([onMessageReceived]). [activeChatPeer] stays set while Min is in the
     * background with the chat open, and the chat list then counted read
     * what the store kept unread.
     */
    internal fun readsOnArrival(peerHashHex: String): Boolean = readReceipts.isOnScreen(peerHashHex)

    /** TASK-418: a message from [peerHashHex] arrived; acknowledged if its chat is on screen. */
    internal fun onMessageReceived(peerHashHex: String) = readReceipts.onMessageReceived(peerHashHex)

    // TASK-426: a voice start marks the voice heard; the same "Read receipts" setting gates the receipt.
    private val heardReceipts = HeardReceiptTrigger(enabled = { app.sendReadReceipts }, mark = ::markVoiceHeard)

    /** TASK-426: the user started the peer's voice note stamped [voiceTsF64]. */
    fun onVoiceStarted(peerHashHex: String, voiceTsF64: Double) =
        heardReceipts.onVoiceStarted(peerHashHex, voiceTsF64)

    /**
     * TASK-426: mark the peer's voice note [voiceTsF64] heard in the store
     * and, with [receipt], tell the peer (`min:heard`) — only on the voice's
     * first start in its life (the store decides). The core owes the
     * receipt until the peer's announce if the peer is away.
     */
    private fun markVoiceHeard(peerHashHex: String, voiceTsF64: Double, receipt: Boolean) {
        val binder = AppContainer.binder.value ?: return
        val identity = app.activeIdentity ?: return
        // PROD-ANDROID-CONC: metadata fire-and-forget UniFFI call → IO.
        scope.launchFfi("markVoiceHeard") {
            binder.nodeRepository.markVoiceHeard(identity, peerHashHex, voiceTsF64, receipt)
        }
    }

    /**
     * TASK-427: mark the chat with the peer read in the store and, with [receipt],
     * send the peer a read receipt (MSGR-READ; [readReceipts] decides when).
     * The FFI writes the mark first, then fetches the cursor itself (MAX
     * lxmf_timestamp_f64 from the inbox for the peer) and sends an opportunistic
     * empty-content LXMF. NotRunning / empty inbox ⇒ no receipt, the mark stays.
     */
    private fun markChatRead(peerHashHex: String, receipt: Boolean) {
        val binder = AppContainer.binder.value ?: return
        val identity = app.activeIdentity ?: return
        // MSGR-DELIVERY: the "Read receipts" toggle (default ON) is the gate of
        // [readReceipts]. It sits here, not in core: not sending is more reliable
        // than sending and asking the recipient not to show it.
        //
        // Incoming receipts are still ALWAYS accepted — only their display is suppressed, in
        // `ChatScreen` (READ-RECEIPTS-OFF-STILL-SHOWS-THEIRS). The difference is
        // significant: having accepted them, we keep the fact in the history and can show
        // it if the person turns the toggle back on; refusing to accept would lose it
        // irrevocably. The toggle's label promises "you won't see", not "we won't
        // save", and exactly what is promised is what is done.
        // PROD-ANDROID-CONC: metadata fire-and-forget UniFFI call → IO.
        scope.launchFfi("markChatRead") {
            binder.nodeRepository.markChatRead(identity, peerHashHex, receipt)
        }
    }

    /**
     * MSGR-REACT: send an emoji reaction to the peer's message `targetTs`.
     * `emoji=""` ⇒ unreact (clear). Local echo is done in node_loop
     * synchronously (the UI gets `ReactionApplied{side=Mine}` instantly),
     * while the wire goes opportunistically. `targetTs` is taken from `ChatMsg.
     * lxmfTimestampF64` — null ⇒ legacy/pre-v8, cannot react
     * (the caller must check before the call; the UI greys out the menu item).
     */
    fun react(peerHashHex: String, targetTs: Double, emoji: String) {
        // TASK-502 (2): with no node the reaction has nowhere to go (the echo
        // is the node's); the tap says why instead of doing nothing.
        val binder = AppContainer.binder.value
        if (binder == null) {
            state.update { it.copy(error = R.string.err_service_connecting) }
            return
        }
        // PROD-ANDROID-CONC: UniFFI call → IO.
        scope.launch(Dispatchers.IO) {
            runCatching { binder.nodeRepository.sendReaction(peerHashHex, targetTs, emoji) }
                .onFailure { e ->
                    Timber.w(e, "sendReaction failed")
                    state.update { it.copy(error = refusalNotice(e, R.string.err_reaction_failed)) }
                }
        }
    }

    /**
     * A-S4d: initiate a PQXDH→MLS secure session with the peer. Idempotent
     * (a repeat call when already Established or Pending = no-op in core).
     * Completion arrives via `SecureSessionEstablished` (green shield)
     * or `SecureSessionFailed` (toast via `state.error`).
     */
    fun establishSecure(peerHashHex: String) {
        val binder = AppContainer.binder.value
        if (binder == null) {
            state.update { it.copy(error = R.string.err_service_connecting) }
            return
        }
        if (state.value.secureSessions.contains(peerHashHex)) return
        if (state.value.securePending.contains(peerHashHex)) return
        state.update { it.copy(securePending = it.securePending + peerHashHex) }
        // PROD-ANDROID-CONC: UniFFI on IO; onFailure touches only state (atomically).
        scope.launch(Dispatchers.IO) {
            runCatching { binder.nodeRepository.establishSecureSession(peerHashHex) }
                .onFailure { e ->
                    Timber.w(e, "establishSecureSession failed")
                    state.update {
                        it.copy(
                            securePending = it.securePending - peerHashHex,
                            error = newerAppNotice(e, R.string.err_secure_session),
                        )
                    }
                }
        }
    }

    /**
     * FT-1: identity-exchange bootstrap when adding a contact via QR.
     * The QR carries only dest_hash (no pub key), so core does a
     * self-announce (the peer learns our pub key → can verify our
     * incoming messages) + a PathRequest (we learn the peer's path/identity). Without this
     * the first message to a QR contact is parked as a MISS until the periodic
     * announce tick. Fire-and-forget: errors are not fatal (the next tick/
     * PathRequest from the send path resolves things anyway); a silent no-op if the
     * service is still connecting.
     */
    fun resolveContact(peerHashHex: String) {
        val binder = AppContainer.binder.value ?: return
        // PROD-ANDROID-CONC: fire-and-forget UniFFI call → IO.
        scope.launchFfi("resolveContact") {
            binder.nodeRepository.resolveContact(peerHashHex)
        }
    }

    private companion object {
        // MSGR-TYPING:
        // - Send-side debounce: at most one marker per 5 seconds per peer
        //   (the user types = many keystrokes; the wire — few).
        const val TYPING_SEND_DEBOUNCE_MS = 5_000L
    }
}
