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
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.getAndUpdate
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.MinApp
import org.min.android.R
import org.min.android.nfc.MinCardHolder
import org.min.android.nfc.MinCardReader
import org.min.android.nfc.MinNfc
import org.min.android.nfc.NfcReadOutcome
import org.min.android.nfc.NfcState
import org.min.android.nfc.NfcStep
import org.min.android.nfc.SessionEnd
import org.min.android.qr.IntroQr
import org.min.android.qr.IntroQrAssembler
import org.min.android.qr.IntroQrScanLog
import org.min.android.security.sealedContactPrefs
import org.min.android.service.needsNewerApp
import org.min.android.store.ContactStore
import org.min.android.ui.components.QR_FRAME_INTERVAL_MS
import org.min.android.uri.CardFile
import org.min.android.uri.IntroUri
import timber.log.Timber
import uniffi.min_ffi.FfiException
import uniffi.min_ffi.IntroQrFountain
import uniffi.min_ffi.IntroQrOffer
import uniffi.min_ffi.introQrFountainFrames

/**
 * How an imported card reached us; it decides what the import may write
 * (`recordIntroducedContact`). [CAMERA] — filmed off the other phone's
 * screen in a scan the user started, the out-of-band channel the old
 * `min://contact` QR scan was trusted as (MSGR-VERIFY). [NFC] — a tap, in
 * person too, so it verifies as well (decision 2026-10-19).
 * [LINK] — pasted or opened as `min://intro`: it can come from anyone, so
 * it waits for the user's "Add to contacts" and never verifies.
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

    /**
     * TASK-584: a pasted link's card passed every check and nothing of it
     * was written; "Add [name]?" asks the user before the import. [link] is
     * the text it was read from; [blocked] — the user blocked its owner.
     */
    class LinkPeeked(
        val link: String,
        val name: String,
        val hashHex: String,
        val blocked: Boolean = false,
    ) : NfcNotice

    /**
     * TASK-863: the link's owner is a contact the user blocked. Taking the
     * card in would give them back the way to this phone that blocking erased.
     */
    data object BlockedContact : NfcNotice

    /** The other phone is not on the exchange screen (or, on an older build, has not pressed "Show"). */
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

    /** The card is the user's own: a link copied here and read back here. */
    data object OwnCard : NfcNotice

    /** TASK-697: storing the contact met data a newer Min wrote. */
    data object NeedsNewerApp : NfcNotice

    /**
     * Own card could not be assembled (no identity / FFI error). [newer]:
     * TASK-697, the identity or the store is a newer Min's.
     */
    class ExportFailed(val message: String, val newer: Boolean = false) : NfcNotice

    /** TASK-595: the public link is still out: its revocation did not go through. */
    data object PublicRevokeFailed : NfcNotice

    /**
     * ONBOARD-1: our own card is assembled and wrapped in a link — what remains is to
     * copy it. A separate outcome, not a state field: copying is a user
     * action, and the button for it sits with the other
     * outcomes.
     */
    class LinkReady(val link: String, val public: Boolean = false) : NfcNotice

    /** TASK-928: our card is written to [file]; what remains is to hand it to an app the person picks. */
    class FileReady(val file: File) : NfcNotice
}

data class NfcExchangeUi(
    val nfc: NfcState = NfcState.NO_HARDWARE,
    /** TASK-398: the tap under way or just over; `null` — the phones have not met. */
    val exchange: ExchangeProgress? = null,
    /** How the last tap ended; `null` — none has ended since the screen was reset. */
    val result: ExchangeResult? = null,
    val notice: NfcNotice? = null,
    /** Our card as QR frames while it is being shown; `null` — not shown. */
    val qrFrames: List<String>? = null,
    /** TASK-396: frames of a card being filmed; `null` — none read yet. */
    val scan: CardScan? = null,
    /** TASK-595: a public link is out and not revoked. */
    val publicLink: Boolean = false,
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

    /** TASK-396: the frames of the card the camera is collecting (`MINC1:`, builds before TASK-637). */
    private var assembler = IntroQrAssembler()

    /**
     * TASK-637: the fountain frames (`MINC2:`) the camera is collecting, assembled in
     * `min-ffi`. Made at the first such frame: the native library is not loaded for a
     * screen that never scans one (nor in JVM tests of the screens).
     */
    private var fountain: IntroQrFountain? = null

    /** TASK-637: what the camera saw of this card, for the journal. */
    private var scanLog = newScanLog()

    private fun newScanLog() = IntroQrScanLog(QR_FRAME_INTERVAL_MS) { android.os.SystemClock.elapsedRealtime() }

    /**
     * TASK-398: a tap is under way on this side; the role must not flip
     * under it ([nextReading]). The reader flag is written on the NFC thread,
     * the card flag on the main one, and the role loop reads both.
     */
    @Volatile
    private var readerBusy = false

    @Volatile
    private var cardBusy = false

    private val reader = MinCardReader(
        // The same bytes the card side hands out: armed for the screen's life.
        ownCard = MinCardHolder::armedCard,
        onStep = { step ->
            if (step == NfcStep.Found) readerBusy = true
            onTapStep(step.progress(ExchangeRole.READER))
        },
        onOutcome = { outcome ->
            readerBusy = false
            viewModelScope.launch { handle(outcome) }
        },
    )

    /** TASK-398: the card side of the same tap, heard through [MinCardHolder]. */
    private val cardListener = object : MinCardHolder.Listener {
        override fun onStep(step: NfcStep) {
            if (step == NfcStep.Found) cardBusy = true
            onTapStep(step.progress(ExchangeRole.CARD))
        }

        override fun onReceived(card: ByteArray) {
            setProgress(ExchangeProgress(ExchangeRole.CARD, ExchangeStage.CHECKING))
            viewModelScope.launch {
                if (importCard(card, CardSource.NFC)) finish(ExchangeResult.MUTUAL, ExchangeRole.CARD)
            }
        }

        override fun onEnded(end: SessionEnd) {
            cardBusy = false
            // A card that arrived whole is finished by its import, above.
            if (end.received) return
            val result = cardSideResult(end)
            if (result == null) {
                _state.update { it.copy(exchange = null, notice = NfcNotice.Interrupted) }
            } else {
                Timber.i("nfc exchange: ended %s (card)", result)
                _state.update { it.copy(result = result) }
            }
        }
    }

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
        override fun onStop(owner: LifecycleOwner) = stopExchange()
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
                notice = NfcNotice.ExportFailed(e.message ?: "export", newer = needsNewerApp(e)),
            )
            null
        }
    }

    /**
     * TASK-398: the exchange in one tap, for as long as the screen is resumed
     * (the caller cancels it). Nobody picks a role: our card is handed to the
     * HCE service for the whole run, and reader mode goes on and off in
     * windows of random length ([roleWindowMs]) — reader mode switches card
     * emulation off, so two phones on this screen meet when one is reading
     * and the other is not. Whichever reads, reads first and writes its own
     * card back in the same session ([MinCardExchange]).
     *
     * Until the card is armed the service refuses — nothing is handed out
     * silently. Call on the main thread.
     */
    suspend fun exchange(activity: Activity) {
        var built: ByteArray? = null
        // TASK-213: the card is built on IO; an ON_STOP that lands meanwhile
        // must win, so arming re-checks the process state on this (main)
        // thread, the one that delivers ON_STOP.
        suspend fun arm(): Boolean = MinCardHolder.armAfter(
            build = { built ?: ownCard().also { built = it } },
            inForeground = {
                ProcessLifecycleOwner.get().lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
            },
        )
        if (!arm()) return
        MinCardHolder.listener = cardListener
        var reading = false
        try {
            while (true) {
                delay(roleWindowMs())
                if (_state.value.result?.final == true) {
                    // Done: nothing more to move until "Another one".
                    if (reading) reader.disable(activity)
                    reading = false
                    stopExchange()
                    // TASK-595: a card lets one person in; the next tap
                    // hands out a fresh one.
                    built = null
                    continue
                }
                if (!MinCardHolder.isArmed && !arm()) return
                val next = nextReading(reading, busy = readerBusy || cardBusy)
                if (next == reading) continue
                if (next) reader.enable(activity) else reader.disable(activity)
                reading = next
            }
        } finally {
            reader.disable(activity)
            MinCardHolder.listener = null
            stopExchange()
            readerBusy = false
            cardBusy = false
        }
    }

    /** "Another one": the screen is ready for the next tap. */
    fun another() {
        _state.update { it.copy(exchange = null, result = null, notice = null) }
    }

    /** A step of a tap on either side; a new tap clears what the last one left. */
    private fun onTapStep(progress: ExchangeProgress) {
        if (progress.stage == ExchangeStage.FOUND) {
            _state.update { it.copy(result = null, notice = null) }
        }
        setProgress(progress)
    }

    /** Move the ring; each change of stage is logged at INFO, for debugging a tap. */
    private fun setProgress(progress: ExchangeProgress) {
        val before = _state.getAndUpdate { it.copy(exchange = progress) }.exchange
        if (before?.stage != progress.stage || before.role != progress.role) Timber.i(progress.logLine())
    }

    private fun finish(result: ExchangeResult, role: ExchangeRole) {
        if (result == ExchangeResult.MUTUAL) setProgress(ExchangeProgress(role, ExchangeStage.DONE))
        Timber.i("nfc exchange: ended %s (%s)", result, role.name.lowercase())
        _state.update { it.copy(result = result) }
    }

    /**
     * ONBOARD-1: the same card, but the carrier is a text link.
     *
     * A link is needed where a tap is unavailable: one of the two has no NFC,
     * or the introduction happens not nearby at all. The animated QR card ([IntroQr])
     * also carries the whole card, but only to a camera that is nearby.
     *
     * TASK-595: every link is a fresh card and carries the secret of the first
     * contact: whoever reads it can reach us until it is used, and only the
     * first one who writes gets in. It is not the recovery phrase, but it is
     * not public either.
     */
    fun exportLink() {
        viewModelScope.launch {
            val card = ownCard() ?: return@launch
            _state.value = _state.value.copy(notice = NfcNotice.LinkReady(IntroUri.build(card)))
        }
    }

    /** TASK-928: the same one-time card as [exportLink], as a file to send. */
    fun exportFile() {
        viewModelScope.launch { ownCard()?.let { writeFile(it) } }
    }

    /** TASK-928: the public link that is out already, as a file. */
    fun exportPublicFile() {
        val app = getApplication<MinApp>()
        val identity = app.activeIdentity ?: return
        viewModelScope.launch {
            withContext(Dispatchers.IO) {
                runCatching { app.nodeRepository.publicCardExport(identity, identity) }
            }.onSuccess { writeFile(it) }.onFailure { e ->
                Timber.w(e, "public card could not be assembled")
                _state.update {
                    it.copy(notice = NfcNotice.ExportFailed(e.message ?: "export", newer = needsNewerApp(e)))
                }
            }
        }
    }

    private suspend fun writeFile(card: ByteArray) {
        val app = getApplication<MinApp>()
        val owner = app.activeIdentity.orEmpty()
        val written = withContext(Dispatchers.IO) {
            runCatching { CardFile.write(app.cacheDir, owner, IntroUri.build(card)) }
        }
        val notice = written.fold({ NfcNotice.FileReady(it) }, { e ->
            Timber.w(e, "card file not written")
            NfcNotice.ExportFailed(e.message ?: "file")
        })
        _state.update { it.copy(notice = notice) }
    }

    /**
     * TASK-595: the public link — one card every holder may use until it is
     * revoked. The same link from call to call; the person was warned before
     * this is called ([org.min.android.ui.contacts.PublicLinkBlock]).
     */
    fun exportPublicLink() {
        val app = getApplication<MinApp>()
        val identity = app.activeIdentity ?: return
        viewModelScope.launch {
            withContext(Dispatchers.IO) {
                runCatching { app.nodeRepository.publicCardExport(identity, identity) }
            }.onSuccess { card ->
                _state.update {
                    it.copy(publicLink = true, notice = NfcNotice.LinkReady(IntroUri.build(card), public = true))
                }
            }.onFailure { e ->
                Timber.w(e, "public card could not be assembled")
                _state.update {
                    it.copy(notice = NfcNotice.ExportFailed(e.message ?: "export", newer = needsNewerApp(e)))
                }
            }
        }
    }

    /**
     * TASK-595: revoke the public link. The row stays until the node took
     * the revocation: a failure must not read as "revoked".
     */
    fun revokePublicLink() {
        val app = getApplication<MinApp>()
        val identity = app.activeIdentity ?: return
        viewModelScope.launch {
            withContext(Dispatchers.IO) {
                runCatching { app.nodeRepository.publicCardRevoke(identity) }
            }.onSuccess {
                _state.update { it.copy(publicLink = false, notice = null) }
            }.onFailure { e ->
                Timber.w(e, "public card not revoked")
                _state.update { it.copy(notice = NfcNotice.PublicRevokeFailed) }
            }
        }
    }

    private suspend fun readPublicLink() {
        val app = getApplication<MinApp>()
        val identity = app.activeIdentity ?: return
        val active = withContext(Dispatchers.IO) {
            runCatching { app.nodeRepository.publicCardActive(identity) }.getOrDefault(false)
        }
        _state.update { it.copy(publicLink = active) }
    }

    /**
     * TASK-584: check a pasted link's card and write nothing — a link can
     * come from anyone, and only "Add" ([importLink]) takes its card in.
     * Whether it is good is answered by `intro_card_peek` in Rust, the same
     * checks `intro_card_import` makes.
     */
    fun peekLink(raw: String) {
        val card = IntroUri.parse(raw)
        val app = getApplication<MinApp>()
        val identity = app.activeIdentity
        if (card == null || identity == null) {
            _state.value = _state.value.copy(notice = NfcNotice.NotOurCard)
            return
        }
        viewModelScope.launch {
            val peer = withContext(Dispatchers.IO) {
                runCatching { app.nodeRepository.introCardPeek(identity, card) }
            }
            peer.fold(
                onSuccess = { p ->
                    val peeked = NfcNotice.LinkPeeked(raw, p.displayName, p.destHashHex, contacts.isBlocked(p.destHashHex))
                    _state.update { it.copy(notice = peeked) }
                },
                onFailure = { e ->
                    Timber.w(e, "link: card rejected")
                    _state.update { it.copy(notice = importFailureNotice(e)) }
                },
            )
        }
    }

    /**
     * ONBOARD-1: accept a card from a pasted link — after "Add" (TASK-584).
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
            readPublicLink()
            val card = ownCard() ?: return@launch
            // TASK-637: the fountain loop; the old loop only if the codec refuses the card.
            val frames = runCatching { introQrFountainFrames(card) }
                .onFailure { Timber.w(it, "fountain QR frames refused — showing the old loop") }
                .getOrElse { IntroQr.frames(card) }
            _state.value = _state.value.copy(qrFrames = frames)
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
        scanLog.decoded(text)
        if (text.startsWith(IntroQr.FOUNTAIN_PREFIX)) {
            val assembler = fountain ?: IntroQrFountain().also { fountain = it }
            when (val offer = assembler.offer(text)) {
                is IntroQrOffer.Ignored -> Unit
                is IntroQrOffer.Progress -> {
                    val needed = offer.needed.toInt()
                    // RaptorQ now and then needs a frame or two past `needed`.
                    _state.value = _state.value.copy(scan = CardScan(minOf(offer.received.toInt(), needed - 1), needed))
                }
                is IntroQrOffer.Corrupt -> scanCorrupt()
                is IntroQrOffer.Complete -> scanComplete(offer.card)
            }
            return
        }
        when (val offer = assembler.offer(text)) {
            IntroQrAssembler.Offer.Ignored -> Unit
            is IntroQrAssembler.Offer.Progress ->
                _state.value = _state.value.copy(scan = CardScan(offer.received, offer.total))
            IntroQrAssembler.Offer.Corrupt -> scanCorrupt()
            is IntroQrAssembler.Offer.Complete -> scanComplete(offer.card)
        }
    }

    private fun scanCorrupt() {
        Timber.w(scanLog.line("corrupt"))
        _state.value = _state.value.copy(scan = _state.value.scan?.copy(received = 0, corrupt = true))
    }

    private fun scanComplete(card: ByteArray) {
        Timber.i(scanLog.line("done"))
        scanLog = newScanLog()
        val total = _state.value.scan?.total ?: 1
        _state.value = _state.value.copy(scan = CardScan(total, total))
        viewModelScope.launch { importCard(card, CardSource.CAMERA) }
    }

    /** Start collecting from scratch ("Another one", or leaving the scanner). */
    fun resetScan() {
        // TASK-637: a scan left before the card assembled is journalled too.
        if (scanLog.started) Timber.i(scanLog.line("gave up"))
        scanLog = newScanLog()
        assembler = IntroQrAssembler()
        fountain?.destroy()
        fountain = null
        _state.value = _state.value.copy(scan = null, notice = null)
    }

    /** Stop handing our card out (leaving the screen, the process going to the background). */
    fun stopExchange() {
        MinCardHolder.disarm()
    }

    private suspend fun handle(outcome: NfcReadOutcome) {
        val failed = when (outcome) {
            is NfcReadOutcome.NotArmed -> NfcNotice.NotArmed
            is NfcReadOutcome.NotOurCard -> NfcNotice.NotOurCard
            is NfcReadOutcome.Interrupted -> NfcNotice.Interrupted
            is NfcReadOutcome.Success -> {
                setProgress(
                    (_state.value.exchange ?: ExchangeProgress.IDLE).copy(stage = ExchangeStage.CHECKING, done = 0, total = 0),
                )
                if (importCard(outcome.card, CardSource.NFC)) {
                    finish(readerResult(outcome.writeBack), ExchangeRole.READER)
                }
                return
            }
        }
        _state.update { it.copy(exchange = null, notice = failed) }
    }

    /** `true` — the card is in; otherwise the notice says why not. */
    private suspend fun importCard(card: ByteArray, source: CardSource): Boolean {
        val app = getApplication<MinApp>()
        val identity = app.activeIdentity
        if (identity == null) {
            _state.update { it.copy(exchange = null, notice = NfcNotice.ExportFailed("no identity")) }
            return false
        }
        val peer = withContext(Dispatchers.IO) {
            runCatching { app.nodeRepository.introCardImport(identity, card) }
        }
        return peer.fold(
            onSuccess = { p ->
                // TASK-691: the import stamped the peer's row "heard now"; the
                // chat header must not read a card as a sign of the peer.
                contacts.markCardImported(p.destHashHex, System.currentTimeMillis())
                // The card's name is its owner's claim (signed since TASK-584) ⇒ it
                // goes on the same shelf as a name heard, not into the user's alias,
                // and only for an address that has none yet.
                if (cardNameToCache(contacts, p.destHashHex, p.displayName)) {
                    contacts.setCachedName(p.destHashHex, p.displayName)
                }
                val added = NfcNotice.Added(introAddedName(p.destHashHex, p.displayName, contacts), p.destHashHex, source)
                _state.update { it.copy(notice = added) }
                true
            },
            onFailure = { e ->
                Timber.w(e, "nfc: card rejected")
                _state.update { it.copy(exchange = null, notice = importFailureNotice(e)) }
                false
            },
        )
    }
}

/**
 * TASK-584: whether a card's [name] goes into the name cache of [hash]: only
 * for an address the book knows nothing of. A known contact's name comes
 * over the pair (TASK-619); a card — even an old one of the same owner,
 * replayed — must not rename it.
 */
internal fun cardNameToCache(contacts: ContactStore, hash: String, name: String): Boolean =
    name.isNotBlank() && !contacts.isContact(hash) && contacts.cachedName(hash) == null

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
    is FfiException.NeedsNewerApp -> NfcNotice.NeedsNewerApp
    is FfiException.IntroCardExpired -> NfcNotice.Expired
    is FfiException.IntroCardOwn -> NfcNotice.OwnCard
    is FfiException.InvalidArgument -> NfcNotice.Rejected(e.message ?: "rejected")
    else -> NfcNotice.ImportFailed
}

/** TASK-697: the text of an [NfcNotice.ExportFailed]. */
@androidx.annotation.StringRes
internal fun exportFailureText(notice: NfcNotice.ExportFailed): Int =
    if (notice.newer) R.string.err_needs_newer_app else R.string.nfc_err_export
