// SPDX-License-Identifier: Apache-2.0
package org.min.android.di

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.min.android.service.ContactRequests
import org.min.android.service.MinBinder
import org.min.android.ui.components.FeedPositions

/**
 * A process-singleton holder of the link with MinService. MainActivity manages the
 * lifetime of bindService (DisposableEffect) and publishes the binder here; the ViewModels
 * read [binder] reactively (null until the Service is connected).
 */
object AppContainer {
    private val _binder = MutableStateFlow<MinBinder?>(null)
    val binder: StateFlow<MinBinder?> = _binder.asStateFlow()

    fun setBinder(b: MinBinder?) {
        _binder.value = b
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
     * TASK-576: the direct chat on screen, so the service takes its lines
     * off the missed-messages notification (and only its).
     */
    private val _openChat = MutableStateFlow<String?>(null)
    val openChat: StateFlow<String?> = _openChat.asStateFlow()

    fun setOpenChat(peerHashHex: String?) {
        _openChat.value = peerHashHex
    }

    /**
     * TASK-581: the open requests for a conversation, one set for the
     * service (it silences their notifications) and the screens.
     */
    val requests = ContactRequests()

    /**
     * TASK-672: where the reader left each chat, so it reopens there; the
     * active account's, cleared with it.
     */
    val feedPositions = FeedPositions()
}
