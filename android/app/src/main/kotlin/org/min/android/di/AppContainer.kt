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
}
