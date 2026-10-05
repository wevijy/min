// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nfc

import android.app.Activity
import android.app.Application
import android.content.Context
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.ContactPrefs
import org.min.android.ContactStore
import org.min.android.IntroUri
import org.min.android.MinApp
import org.min.android.PrefSealer
import org.min.android.SealingContactPrefs
import org.min.android.nfc.MinCardHolder
import org.min.android.nfc.MinCardReader
import org.min.android.nfc.MinNfc
import org.min.android.nfc.NfcReadOutcome
import org.min.android.nfc.NfcState
import timber.log.Timber
import uniffi.min_ffi.FfiException

/** Какая роль включена сейчас. Роли асимметричны — как у QR. */
enum class NfcRole { IDLE, SHOWING, READING }

/**
 * Чем кончилось последнее касание. Строки резолвит экран — VM не знает про
 * ресурсы, чтобы её можно было двигать вместе с UI (ветка `ui-redesign`).
 */
sealed interface NfcNotice {
    /** Контакт добавлен; [name] пустое, если визитка была без метки. */
    class Added(val name: String, val hashHex: String) : NfcNotice

    /** Сосед ещё не нажал «показать». */
    data object NotArmed : NfcNotice

    /** Приложили не min-визитку. */
    data object NotOurCard : NfcNotice

    /** Поле пропало — телефоны развели. */
    data object Interrupted : NfcNotice

    /** Визитка приехала целиком, но не прошла проверку в Rust. */
    class Rejected(val message: String) : NfcNotice

    /**
     * TASK-190: the card was not the problem — storing the contact here
     * failed (store locked or unreadable), so "the card is bad" would mislead.
     */
    data object ImportFailed : NfcNotice

    /**
     * ONBOARD-1: the card is genuine but its pre-key is past the grace window,
     * so the peer has to hand over a fresh one — not the same as a broken card.
     */
    data object Expired : NfcNotice

    /** Не собралась своя визитка (нет identity / ошибка FFI). */
    class ExportFailed(val message: String) : NfcNotice

    /**
     * ONBOARD-1: своя визитка собрана и завёрнута в ссылку — осталось
     * скопировать. Отдельный исход, а не поле состояния: копирование это
     * действие пользователя, и кнопка для него живёт там же, где остальные
     * исходы.
     */
    class LinkReady(val link: String) : NfcNotice
}

data class NfcExchangeUi(
    val nfc: NfcState = NfcState.NO_HARDWARE,
    val role: NfcRole = NfcRole.IDLE,
    /** Прогресс чтения: принято чанков из скольких. `null` — не читаем. */
    val progress: Pair<Int, Int>? = null,
    val notice: NfcNotice? = null,
)

/**
 * ONBOARD-1-NFC: вся логика обмена визитками. Экран остаётся тонким
 * намеренно — UI мигрирует отдельной веткой, и размазывать по нему
 * NFC-состояние значило бы переписывать его заново после переезда.
 */
class NfcExchangeViewModel(app: Application) : AndroidViewModel(app) {

    private val _state = MutableStateFlow(NfcExchangeUi())
    val state: StateFlow<NfcExchangeUi> = _state.asStateFlow()

    private val contacts: ContactStore by lazy {
        ContactStore(
            SealingContactPrefs(
                object : ContactPrefs {
                    private val p = getApplication<Application>()
                        .getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE)

                    override fun getString(key: String): String? = p.getString(key, null)

                    override fun putString(key: String, value: String) {
                        p.edit().putString(key, value).apply()
                    }

                    override fun remove(key: String) {
                        p.edit().remove(key).apply()
                    }
                },
                PrefSealer,
            ),
        )
    }

    private val reader = MinCardReader(
        onProgress = { received, total ->
            _state.value = _state.value.copy(progress = received to total)
        },
        onOutcome = { outcome -> viewModelScope.launch { handle(outcome) } },
    )

    /**
     * `NFC-CARD-ARMED-SURVIVES-BACKGROUNDING-AND-APPLOCK`: единственным
     * снятием режима «показать» было разрушение композиции экрана
     * (`DisposableEffect(Unit).onDispose`), а бэкграундинг её не разрушает.
     * Телефон под PIN-гейтом продолжал отдавать визитку скрытому ридеру.
     *
     * Наблюдаем тот же ON_STOP, что гасит DEK в [MinApp]: уход ВСЕГО процесса
     * в фон (не transient-переход в picker/сканер, иначе обмен ломался бы на
     * каждом системном диалоге). Держатель гасится и там — на случай, если
     * VM уже нет; здесь дополнительно приводится в правду роль в UI.
     */
    private val backgroundObserver = object : DefaultLifecycleObserver {
        override fun onStop(owner: LifecycleOwner) = stopShowing()
    }

    init {
        ProcessLifecycleOwner.get().lifecycle.addObserver(backgroundObserver)
    }

    override fun onCleared() {
        ProcessLifecycleOwner.get().lifecycle.removeObserver(backgroundObserver)
        MinCardHolder.disarm()
        super.onCleared()
    }

    /** Пересчитать доступность NFC — она меняется из системных настроек. */
    fun refreshAvailability() {
        _state.value = _state.value.copy(nfc = MinNfc.state(getApplication()))
    }

    fun dismissNotice() {
        _state.value = _state.value.copy(notice = null)
    }

    /**
     * Собрать СВОЮ визитку. Общее у касания и у ссылки — носители разные,
     * материал один и тот же.
     *
     * Метка в визитке — ровно то имя, что уходит в announce (`identity_name`
     * в `profile::encode`). Она непроверяема, и это честно: адрес
     * доказывается ключами, имя — подсказка.
     *
     * `null` ⇒ исход уже выставлен в состояние, вызывающему делать нечего.
     */
    private suspend fun ownCard(): ByteArray? {
        val app = getApplication<MinApp>()
        val identity = app.activeIdentity
        if (identity == null) {
            _state.value = _state.value.copy(notice = NfcNotice.ExportFailed("no identity"))
            return null
        }
        val card = withContext(Dispatchers.IO) {
            runCatching { app.nodeRepository.introCardExport(identity, identity) }
        }
        return card.getOrElse { e ->
            Timber.w(e, "визитка не собралась")
            _state.value = _state.value.copy(
                notice = NfcNotice.ExportFailed(e.message ?: "export"),
            )
            null
        }
    }

    /**
     * Режим «показать»: собрать свою визитку и отдать её HCE-сервису.
     * До этого момента сервис отвечает отказом — визитка не раздаётся молча.
     */
    fun startShowing() {
        viewModelScope.launch {
            // TASK-213: the card is built on IO; an ON_STOP that lands meanwhile
            // must win, so arming re-checks the process state on this (main)
            // thread, the one that delivers ON_STOP.
            val armed = MinCardHolder.armAfter(
                build = { ownCard() },
                inForeground = {
                    ProcessLifecycleOwner.get().lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
                },
            )
            if (armed) _state.value = _state.value.copy(role = NfcRole.SHOWING, progress = null)
        }
    }

    /**
     * ONBOARD-1: та же визитка, но носителем — текстовая ссылка.
     *
     * Ссылка нужна там, где касание недоступно: у одного из двоих нет NFC,
     * или знакомство идёт вообще не рядом. QR сюда не годится — визитка
     * (7058 Б + до 64 Б имени) в него не влезает, потолок v40 в binary/L —
     * 2953 Б.
     *
     * Материал в ссылке публичный: то же, что уходит announce'ом. Поэтому
     * буфер обмена здесь не то же, что фраза восстановления.
     */
    fun exportLink() {
        viewModelScope.launch {
            val card = ownCard() ?: return@launch
            _state.value = _state.value.copy(notice = NfcNotice.LinkReady(IntroUri.build(card)))
        }
    }

    /**
     * ONBOARD-1: принять визитку из вставленной ссылки.
     *
     * Дальше — ровно тот же [importCard], что и у касания: разбор ссылки
     * решает только «чьи это байты доехали», а годятся ли они, отвечает
     * `intro_card_import` в Rust. Второй проверки здесь заводить нельзя,
     * иначе у правила появится второй владелец.
     */
    fun importLink(raw: String) {
        val card = IntroUri.parse(raw)
        if (card == null) {
            _state.value = _state.value.copy(notice = NfcNotice.NotOurCard)
            return
        }
        viewModelScope.launch { importCard(card) }
    }

    fun stopShowing() {
        MinCardHolder.disarm()
        if (_state.value.role == NfcRole.SHOWING) {
            _state.value = _state.value.copy(role = NfcRole.IDLE)
        }
    }

    fun startReading(activity: Activity) {
        reader.enable(activity)
        _state.value = _state.value.copy(role = NfcRole.READING, progress = null)
    }

    fun stopReading(activity: Activity) {
        reader.disable(activity)
        if (_state.value.role == NfcRole.READING) {
            _state.value = _state.value.copy(role = NfcRole.IDLE, progress = null)
        }
    }

    /** Уход с экрана обязан снять ОБЕ роли — иначе телефон продолжит раздавать. */
    fun releaseAll(activity: Activity) {
        MinCardHolder.disarm()
        reader.disable(activity)
        _state.value = _state.value.copy(role = NfcRole.IDLE, progress = null)
    }

    private suspend fun handle(outcome: NfcReadOutcome) {
        when (outcome) {
            is NfcReadOutcome.NotArmed ->
                _state.value = _state.value.copy(notice = NfcNotice.NotArmed, progress = null)

            is NfcReadOutcome.NotOurCard ->
                _state.value = _state.value.copy(notice = NfcNotice.NotOurCard, progress = null)

            is NfcReadOutcome.Interrupted ->
                _state.value = _state.value.copy(notice = NfcNotice.Interrupted, progress = null)

            is NfcReadOutcome.Success -> importCard(outcome.card)
        }
    }

    private suspend fun importCard(card: ByteArray) {
        val app = getApplication<MinApp>()
        val identity = app.activeIdentity
        if (identity == null) {
            _state.value = _state.value.copy(notice = NfcNotice.ExportFailed("no identity"))
            return
        }
        val peer = withContext(Dispatchers.IO) {
            runCatching { app.nodeRepository.introCardImport(identity, card) }
        }
        peer.fold(
            onSuccess = { p ->
                // Метка из визитки непроверяема ⇒ ложится в ту же полку, что
                // имя из announce, а не в пользовательский alias.
                if (p.displayName.isNotBlank()) {
                    contacts.setCachedName(p.destHashHex, p.displayName)
                }
                _state.value = _state.value.copy(
                    notice = NfcNotice.Added(p.displayName, p.destHashHex),
                    progress = null,
                )
            },
            onFailure = { e ->
                Timber.w(e, "nfc: визитка отвергнута")
                _state.value = _state.value.copy(notice = importFailureNotice(e), progress = null)
            },
        )
    }
}

/**
 * TASK-190: what the user is told when `intro_card_import` fails. Card-level
 * rejections arrive as `InvalidArgument`, an expired pre-key as
 * `IntroCardExpired`, and a failed local write as `Store` (lib.rs
 * `intro_card_error_to_ffi`); everything but the first two is about this
 * phone, not the card.
 */
internal fun importFailureNotice(e: Throwable): NfcNotice = when (e) {
    is FfiException.IntroCardExpired -> NfcNotice.Expired
    is FfiException.InvalidArgument -> NfcNotice.Rejected(e.message ?: "rejected")
    else -> NfcNotice.ImportFailed
}
