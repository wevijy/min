package org.min.android.ui.nfc

import android.app.Activity
import android.app.Application
import android.content.Context
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.DefaultLifecycleObserver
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
import org.min.android.MinApp
import org.min.android.PrefSealer
import org.min.android.SealingContactPrefs
import org.min.android.nfc.MinCardHolder
import org.min.android.nfc.MinCardReader
import org.min.android.nfc.MinNfc
import org.min.android.nfc.NfcReadOutcome
import org.min.android.nfc.NfcState
import timber.log.Timber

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

    /** Не собралась своя визитка (нет identity / ошибка FFI). */
    class ExportFailed(val message: String) : NfcNotice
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
     * Режим «показать»: собрать свою визитку и отдать её HCE-сервису.
     * До этого момента сервис отвечает отказом — визитка не раздаётся молча.
     */
    fun startShowing() {
        val app = getApplication<MinApp>()
        val identity = app.activeIdentity
        if (identity == null) {
            _state.value = _state.value.copy(notice = NfcNotice.ExportFailed("no identity"))
            return
        }
        viewModelScope.launch {
            val card = withContext(Dispatchers.IO) {
                // Метка в визитке — ровно то имя, что уходит в announce
                // (`identity_name` в `profile::encode`). Она непроверяема, и
                // это честно: адрес доказывается ключами, имя — подсказка.
                runCatching { app.nodeApi.introCardExport(identity, identity) }
            }
            card.fold(
                onSuccess = {
                    MinCardHolder.arm(it)
                    _state.value = _state.value.copy(role = NfcRole.SHOWING, progress = null)
                },
                onFailure = { e ->
                    Timber.w(e, "nfc: визитка не собралась")
                    _state.value = _state.value.copy(
                        notice = NfcNotice.ExportFailed(e.message ?: "export"),
                    )
                },
            )
        }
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
            runCatching { app.nodeApi.introCardImport(identity, card) }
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
                _state.value = _state.value.copy(
                    notice = NfcNotice.Rejected(e.message ?: "rejected"),
                    progress = null,
                )
            },
        )
    }
}
