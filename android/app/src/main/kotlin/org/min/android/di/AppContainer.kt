// SPDX-License-Identifier: Apache-2.0
package org.min.android.di

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.min.android.service.MinBinder

/**
 * Process-singleton держатель связки с MinService. MainActivity управляет
 * жизнью bindService (DisposableEffect) и публикует binder сюда; ViewModel'и
 * реактивно читают [binder] (null до подключения Service).
 */
object AppContainer {
    private val _binder = MutableStateFlow<MinBinder?>(null)
    val binder: StateFlow<MinBinder?> = _binder.asStateFlow()

    fun setBinder(b: MinBinder?) {
        _binder.value = b
    }

    /**
     * MSGR-APPLOCK: разблокирован ли UI в текущем «foreground-сеансе».
     * Default `false` = заблокирован при старте процесса (показывать
     * gate решает [org.min.android.AppLockVault.isEnabled]). Успешный
     * PIN/биометрия → `setUnlocked(true)`; уход ВСЕГО процесса в фон
     * (A4 ProcessLifecycleOwner ON_STOP) → `lock()`. Сеансовый, НЕ
     * persist — рестарт процесса = снова заблокирован.
     */
    private val _unlocked = MutableStateFlow(false)
    val unlocked: StateFlow<Boolean> = _unlocked.asStateFlow()

    fun setUnlocked(value: Boolean) {
        _unlocked.value = value
    }

    /** Принудительно заблокировать (relock при уходе процесса в фон). */
    fun lock() {
        _unlocked.value = false
    }
}
