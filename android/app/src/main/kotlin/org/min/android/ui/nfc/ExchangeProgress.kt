// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nfc

import kotlin.random.Random
import org.min.android.nfc.NfcStep
import org.min.android.nfc.SessionEnd
import org.min.android.nfc.WriteBack

/**
 * TASK-398: which side of the tap this phone turned out to be. Nobody
 * picks it: the screen alternates reader mode on and off ([roleWindowMs]),
 * and whichever phone is reading when they meet reads.
 */
enum class ExchangeRole { READER, CARD }

/** The five stages of artboard `Exchange`. */
enum class ExchangeStage { FOUND, RECEIVING, SENDING, CHECKING, DONE }

/**
 * Where one exchange is: the ring's percent and "stage N of 5". [done] of
 * [total] chunks belong to the current stage when it moves a card.
 */
data class ExchangeProgress(
    val role: ExchangeRole,
    val stage: ExchangeStage,
    val done: Int = 0,
    val total: Int = 0,
) {
    /** The stages in the order they happen on this phone. */
    val stages: List<ExchangeStage>
        get() = when (role) {
            ExchangeRole.READER -> READER_ORDER
            ExchangeRole.CARD -> CARD_ORDER
        }

    /** 1-based, for "stage N of 5". */
    val number: Int get() = stages.indexOf(stage) + 1

    val percent: Int
        get() {
            if (stage == ExchangeStage.DONE) return 100
            val at = number - 1
            val before = STAGE_WEIGHTS.take(at).sum()
            val within = if (total > 0) STAGE_WEIGHTS[at] * minOf(done, total) / total else 0
            return before + within
        }

    /** The INFO line each stage change writes, for debugging a tap. */
    fun logLine(): String =
        "nfc exchange: stage $number/${stages.size} $stage $percent% ($done/$total, ${role.name.lowercase()})"

    companion object {
        /** Before the phones meet. */
        val IDLE = ExchangeProgress(ExchangeRole.READER, ExchangeStage.FOUND)

        /** Percent per stage, in order (artboard: 5/45/45/5). */
        private val STAGE_WEIGHTS = listOf(5, 45, 45, 5, 0)

        private val READER_ORDER = listOf(
            ExchangeStage.FOUND, ExchangeStage.RECEIVING, ExchangeStage.SENDING, ExchangeStage.CHECKING, ExchangeStage.DONE,
        )
        private val CARD_ORDER = listOf(
            ExchangeStage.FOUND, ExchangeStage.SENDING, ExchangeStage.RECEIVING, ExchangeStage.CHECKING, ExchangeStage.DONE,
        )
    }
}

/** Where a step of the tap puts this phone's side of it. */
internal fun NfcStep.progress(role: ExchangeRole): ExchangeProgress = when (this) {
    NfcStep.Found -> ExchangeProgress(role, ExchangeStage.FOUND)
    is NfcStep.Receiving -> ExchangeProgress(role, ExchangeStage.RECEIVING, done, total)
    is NfcStep.Sending -> ExchangeProgress(role, ExchangeStage.SENDING, done, total)
}

/**
 * Whether reader mode is on for the next window. A tap in progress keeps the
 * role it started in: turning reader mode off cuts our read, and turning it
 * on ends card emulation, which cuts the peer's.
 */
internal fun nextReading(reading: Boolean, busy: Boolean): Boolean = if (busy) reading else !reading

/**
 * How long one role lasts before the phone flips to the other, drawn
 * anew each time so two phones on the screen do not stay in step. Not
 * measured on phones yet: the phone round tunes it.
 */
internal fun roleWindowMs(random: Random = Random.Default): Long =
    random.nextLong(ROLE_WINDOW_MIN_MS, ROLE_WINDOW_MAX_MS + 1)

private const val ROLE_WINDOW_MIN_MS = 300L
private const val ROLE_WINDOW_MAX_MS = 800L

/** How a finished exchange ended, for the result line of the screen. */
enum class ExchangeResult {
    /** Each phone has the other's card. */
    MUTUAL,

    /** We have their card; ours did not get through — touch again. */
    THEIRS_ONLY_RETRY,

    /** We have their card; their build only gives. */
    THEIRS_ONLY_OLD_PEER,

    /** They have our card; theirs did not get through — touch again. */
    OURS_ONLY_RETRY,

    /** They read our card; their build only reads. */
    OURS_ONLY_OLD_PEER,
    ;

    /** Nothing is left to move: the screen stops tapping until "Another one". */
    val final: Boolean get() = this == MUTUAL
}

/** What became of our card on the reader side. */
internal fun readerResult(writeBack: WriteBack): ExchangeResult = when (writeBack) {
    WriteBack.SENT -> ExchangeResult.MUTUAL
    WriteBack.PEER_ONE_WAY -> ExchangeResult.THEIRS_ONLY_OLD_PEER
    WriteBack.INTERRUPTED, WriteBack.NOT_OFFERED -> ExchangeResult.THEIRS_ONLY_RETRY
}

/**
 * How a session on the card side ended; `null` — the field went before
 * the reader had our card, so nothing finished (a plain interruption).
 */
internal fun cardSideResult(end: SessionEnd): ExchangeResult? = when {
    end.received -> ExchangeResult.MUTUAL
    !end.sentAll -> null
    end.writeStarted -> ExchangeResult.OURS_ONLY_RETRY
    else -> ExchangeResult.OURS_ONLY_OLD_PEER
}
