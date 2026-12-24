// SPDX-License-Identifier: Apache-2.0
package org.min.android.di

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import org.min.android.service.ContactRequests
import org.min.android.service.MinBinder
import org.min.android.service.PeerClocks
import org.min.android.ui.components.FeedPositions

/**
 * A process-singleton holder of the link with MinService. MainActivity manages the
 * lifetime of bindService (DisposableEffect) and publishes the binder here; the ViewModels
 * read [binder] reactively (null until the Service is connected).
 */
object AppContainer {
    private val _binder = MutableStateFlow<MinBinder?>(null)
    val binder: StateFlow<MinBinder?> = _binder.asStateFlow()

    /** Who bound the [binder] now published. */
    private var binderOwner: Any? = null

    /** Main thread. [owner] is who bound [b]; see [releaseBinder]. */
    fun setBinder(b: MinBinder?, owner: Any? = null) {
        binderOwner = owner.takeIf { b != null }
        _binder.value = b
    }

    /**
     * [owner] is done with the service. TASK-881: a new activity may already
     * have bound it — the old one's stop comes after the new one's start —
     * and then the binder stays with the new one.
     */
    fun releaseBinder(owner: Any) {
        if (binderOwner === owner) setBinder(null)
    }

    /**
     * MSGR-APPLOCK: whether the UI is unlocked in the current "foreground session".
     * Default `false` = locked at process start (whether to show the
     * gate is decided by [org.min.android.security.AppLockVault.isEnabled]). A successful
     * PIN/biometric → `setUnlocked(true)`; the whole process going to the background
     * (A4 ProcessLifecycleOwner ON_STOP) → `lock()`. Session-scoped, NOT
     * persisted — a process restart = locked again.
     */
    private val _unlocked = MutableStateFlow(false)
    val unlocked: StateFlow<Boolean> = _unlocked.asStateFlow()

    fun setUnlocked(value: Boolean) {
        _unlocked.value = value
    }

    /** Forcibly lock (relock when the process goes to the background). */
    fun lock() {
        _unlocked.value = false
    }

    /**
     * TASK-576: the chat on screen, so the service takes its lines off the
     * missed-messages notification (and only its). TASK-736: and raises none
     * for it while Min is open. A [org.min.android.service.MissedTracker]
     * key: a direct chat's peer hash, a group's or a channel's
     * [org.min.android.ui.chats.FeedItem] key.
     */
    private val _openChat = MutableStateFlow<String?>(null)
    val openChat: StateFlow<String?> = _openChat.asStateFlow()

    fun setOpenChat(peerHashHex: String?) {
        _openChat.value = peerHashHex
    }

    /** TASK-736: the chat [key] left the screen; another chat's mark stays. */
    fun clearOpenChat(key: String) {
        _openChat.compareAndSet(key, null)
    }

    /**
     * TASK-581: the open requests for a conversation, one set for the
     * service (it silences their notifications) and the screens.
     */
    val requests = ContactRequests()

    /** TASK-871: the contacts whose clocks differ from this phone's. */
    val peerClocks = PeerClocks()

    /**
     * TASK-730: how many times a restore put an account in place in this
     * process. The models that hold an account's chats read them again when
     * it moves; the restore's own reset of the node does not tell them.
     */
    private val _accountSwaps = MutableStateFlow(0)
    val accountSwaps: StateFlow<Int> = _accountSwaps.asStateFlow()

    /** TASK-730: a restore applied; the account on disk is not the one read. */
    fun accountSwapped() {
        _accountSwaps.update { it + 1 }
    }

    /**
     * TASK-672: where the reader left each chat, so it reopens there; the
     * active account's, cleared with it.
     */
    val feedPositions = FeedPositions()
}
