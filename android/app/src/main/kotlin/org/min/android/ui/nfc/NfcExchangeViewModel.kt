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
import org.min.android.store.ContactStore
import org.min.android.qr.IntroQr
import org.min.android.qr.IntroQrAssembler
import org.min.android.uri.IntroUri
import org.min.android.MinApp
import org.min.android.security.sealedContactPrefs
import org.min.android.nfc.MinCardHolder
import org.min.android.nfc.MinCardReader
import org.min.android.nfc.MinNfc
import org.min.android.nfc.NfcReadOutcome
import org.min.android.nfc.NfcState
import timber.log.Timber
import uniffi.min_ffi.FfiException

/** Which role is enabled now. The roles are asymmetric — as with QR. */
enum class NfcRole { IDLE, SHOWING, READING }

/**
 * How an imported card reached us; it decides what the import may write
 * (`recordIntroducedContact`). [CAMERA] — filmed off the other phone's
 * screen in a scan the user started, the out-of-band channel the old
 * `min://contact` QR scan was trusted as (MSGR-VERIFY). [NFC] — a tap, in
 * person too. [LINK] — pasted or opened as `min://intro`: it can come from
 * anyone, so it waits for the user's "Add to contacts".
 */
enum class CardSource { CAMERA, NFC, LINK }

/**
 * How the last tap ended. The screen resolves the strings — the VM does not know about
 * resources, so that it can be moved together with the UI (branch `ui-redesign`).
 */
sealed interface NfcNotice {
    /**
     * The card was imported; [name] is empty if the card had no label.
     * [source] decides what the host writes (see [CardSource]).
     */
    class Added(val name: String, val hashHex: String, val source: CardSource) : NfcNotice

    /** The neighbour has not yet pressed "show". */
    data object NotArmed : NfcNotice

    /** A non-min card was touched. */
    data object NotOurCard : NfcNotice

    /** The field disappeared — the phones were separated. */
    data object Interrupted : NfcNotice

    /** The card arrived whole, but failed the check in Rust. */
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

    /** Own card could not be assembled (no identity / FFI error). */
    class ExportFailed(val message: String) : NfcNotice

    /**
     * ONBOARD-1: our own card is assembled and wrapped in a link — what remains is to
     * copy it. A separate outcome, not a state field: copying is a user
     * action, and the button for it sits with the other
     * outcomes.
     */
    class LinkReady(val link: String) : NfcNotice
}

data class NfcExchangeUi(
    val nfc: NfcState = NfcState.NO_HARDWARE,
    val role: NfcRole = NfcRole.IDLE,
    /** Read progress: chunks received out of how many. `null` — not reading. */
    val progress: Pair<Int, Int>? = null,
    val notice: NfcNotice? = null,
    /** Our card as QR frames while it is being shown; `null` — not shown. */
    val qrFrames: List<String>? = null,
    /** TASK-396: frames of a card being filmed; `null` — none read yet. */
    val scan: CardScan? = null,
)

/** TASK-396: how far the camera got with a card: [received] of [total] frames. */
data class CardScan(val received: Int, val total: Int, val corrupt: Boolean = false) {
    val complete: Boolean get() = received == total
}

/**
 * ONBOARD-1-NFC: the whole card-exchange logic. The screen stays thin
 * on purpose — the UI migrates in a separate branch, and smearing the NFC state over it
 * would mean rewriting it again after the move.
 */
class NfcExchangeViewModel(app: Application) : AndroidViewModel(app) {

    private val _state = MutableStateFlow(NfcExchangeUi())
    val state: StateFlow<NfcExchangeUi> = _state.asStateFlow()

    private val contacts: ContactStore by lazy {
        ContactStore(
            sealedContactPrefs(
                getApplication<Application>().getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE),
            ),
        )
    }

    /** TASK-396: the frames of the card the camera is collecting. */
    private var assembler = IntroQrAssembler()

    private val reader = MinCardReader(
        onProgress = { received, total ->
            _state.value = _state.value.copy(progress = received to total)
        },
        onOutcome = { outcome -> viewModelScope.launch { handle(outcome) } },
    )

    /**
     * `NFC-CARD-ARMED-SURVIVES-BACKGROUNDING-AND-APPLOCK`: the only way to clear
     * the "show" mode was destroying the screen's composition
     * (`DisposableEffect(Unit).onDispose`), and backgrounding does not destroy it.
     * A phone behind the PIN gate kept handing the card to a hidden reader.
     *
     * We observe the same ON_STOP that wipes the DEK in [MinApp]: the WHOLE process
     * going to the background (not a transient transition to the picker/scanner, otherwise the
     * exchange would break on every system dialog). The holder is wiped there too — in case
     * the VM is already gone; here the role is additionally brought into line with the UI.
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

    /** Recompute NFC availability — it changes from the system settings. */
    fun refreshAvailability() {
        _state.value = _state.value.copy(nfc = MinNfc.state(getApplication()))
    }

    fun dismissNotice() {
        _state.value = _state.value.copy(notice = null)
    }

    /**
     * Assemble OUR card. Common to the tap and the link — the carriers differ,
     * the material is the same.
     *
     * The label in the card is exactly the name that goes into the announce (`identity_name`
     * in `profile::encode`). It is unverifiable, and that is honest: the address
     * is proven by the keys, the name is a hint.
     *
     * `null` ⇒ the outcome is already set in the state, the caller has nothing to do.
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
            Timber.w(e, "card could not be assembled")
            _state.value = _state.value.copy(
                notice = NfcNotice.ExportFailed(e.message ?: "export"),
            )
            null
        }
    }

    /**
     * "Show" mode: assemble our card and hand it to the HCE service.
     * Until this point the service answers with a refusal — the card is not handed out silently.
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
     * ONBOARD-1: the same card, but the carrier is a text link.
     *
     * A link is needed where a tap is unavailable: one of the two has no NFC,
     * or the introduction happens not nearby at all. A QR does not fit here — the card
     * (7058 B + up to 64 B of name) does not fit into it: the v40 ceiling in binary/L is
     * 2953 B.
     *
     * The material in the link is public: the same as what goes out in the announce. So the
     * clipboard here is not the same as the recovery phrase.
     */
    fun exportLink() {
        viewModelScope.launch {
            val card = ownCard() ?: return@launch
            _state.value = _state.value.copy(notice = NfcNotice.LinkReady(IntroUri.build(card)))
        }
    }

    /**
     * ONBOARD-1: accept a card from a pasted link.
     *
     * From here on it is exactly the same [importCard] as for the tap: parsing the link
     * decides only "whose bytes arrived", and whether they are good is answered by
     * `intro_card_import` in Rust. A second check must not be added here,
     * or the rule would get a second owner.
     */
    fun importLink(raw: String) {
        val card = IntroUri.parse(raw)
        if (card == null) {
            _state.value = _state.value.copy(notice = NfcNotice.NotOurCard)
            return
        }
        viewModelScope.launch { importCard(card, CardSource.LINK) }
    }

    /** Show our card as a loop of QR frames: the carrier that needs no network and no NFC. */
    fun showQr() {
        viewModelScope.launch {
            val card = ownCard() ?: return@launch
            _state.value = _state.value.copy(qrFrames = IntroQr.frames(card))
        }
    }

    fun stopQr() {
        _state.value = _state.value.copy(qrFrames = null)
    }

    /**
     * TASK-396: one decoded QR from the in-sheet camera. Frames are collected
     * in any order; the whole card goes to the same [importCard] as the tap
     * and the link, marked as filmed in person.
     */
    fun offerFrame(text: String) {
        if (_state.value.scan?.complete == true) return
        when (val offer = assembler.offer(text)) {
            IntroQrAssembler.Offer.Ignored -> Unit
            is IntroQrAssembler.Offer.Progress ->
                _state.value = _state.value.copy(scan = CardScan(offer.received, offer.total))
            IntroQrAssembler.Offer.Corrupt ->
                _state.value = _state.value.copy(scan = _state.value.scan?.copy(received = 0, corrupt = true))
            is IntroQrAssembler.Offer.Complete -> {
                val total = _state.value.scan?.total ?: 1
                _state.value = _state.value.copy(scan = CardScan(total, total))
                viewModelScope.launch { importCard(offer.card, CardSource.CAMERA) }
            }
        }
    }

    /** Start collecting from scratch ("Another one", or leaving the scanner). */
    fun resetScan() {
        assembler = IntroQrAssembler()
        _state.value = _state.value.copy(scan = null, notice = null)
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

    /** Leaving the screen must clear BOTH roles — otherwise the phone keeps handing out. */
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

            is NfcReadOutcome.Success -> importCard(outcome.card, CardSource.NFC)
        }
    }

    private suspend fun importCard(card: ByteArray, source: CardSource) {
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
                // A label from the card is unverifiable ⇒ it goes on the same shelf as
                // the name from the announce, not into the user's alias.
                if (p.displayName.isNotBlank()) {
                    contacts.setCachedName(p.destHashHex, p.displayName)
                }
                _state.value = _state.value.copy(
                    notice = NfcNotice.Added(
                        introAddedName(p.destHashHex, p.displayName, contacts),
                        p.destHashHex,
                        source,
                    ),
                    progress = null,
                )
            },
            onFailure = { e ->
                Timber.w(e, "nfc: card rejected")
                _state.value = _state.value.copy(notice = importFailureNotice(e), progress = null)
            },
        )
    }
}

/**
 * TASK-266 #2: the name on the "contact added" button and on the chat it
 * opens. A card for a contact the user already named lands on the announce
 * shelf only, so the chat keeps that alias; the card's own label names only
 * an address the user has not named.
 */
internal fun introAddedName(hash: String, cardName: String, aliases: ContactStore): String =
    aliases.nameFor(hash) ?: cardName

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
