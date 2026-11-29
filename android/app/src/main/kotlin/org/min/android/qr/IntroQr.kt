// SPDX-License-Identifier: Apache-2.0
package org.min.android.qr

import java.security.MessageDigest

/**
 * A contact card as a loop of QR frames. The card (key material included,
 * ~7.1 kB) does not fit one QR that a camera reads off a screen, so the
 * showing phone cycles through frames and the reading phone collects them
 * in any order; a frame it missed comes round again on the next loop.
 *
 * Frame: `MINC1:` + Base45 of `total ‖ index ‖ digest ‖ chunk`. Base45
 * keeps every character in the QR alphanumeric mode, which costs ~3 % over
 * raw bytes, where base64 in byte mode would cost a third. The digest (the
 * head of the card's SHA-256) keeps the frames of two cards apart and
 * refuses a card that was read wrong.
 *
 * Only transport: whether the card is genuine is answered by
 * `intro_card_import`, the same check as for NFC and the link ([IntroUri]).
 */
object IntroQr {
    /** Prefix and format version; uppercase, so the frame stays alphanumeric. */
    const val PREFIX = "MINC1:"

    /**
     * Card bytes per frame: keeps a frame within QR version 23 at level H,
     * which the logo in the middle needs (TASK-397). The largest card is 17
     * frames (TASK-414, on trial: a module 7 % larger than at 500 B and
     * version 25, a loop of 3.4 s instead of 3); at 900 B and level L it was 8.
     */
    const val CHUNK_BYTES = 420

    /** The largest chunk [parse] accepts: frames of builds before TASK-397 carried 900 B, before TASK-414 500 B. */
    const val MAX_CHUNK_BYTES = 900

    /** Bytes of SHA-256 that name a card. */
    const val DIGEST_LEN = 8

    /**
     * Frames per card at most. The largest card is 17 at [CHUNK_BYTES] and
     * leaves 18 B spare, so the cap keeps room for a card that grows
     * (24 frames hold 10080 B) instead of [frames] throwing on it.
     */
    const val MAX_FRAMES = 24

    private const val HEADER_LEN = 2 + DIGEST_LEN

    data class Frame(val total: Int, val index: Int, val digest: ByteArray, val chunk: ByteArray)

    /**
     * TASK-637: prefix of a fountain frame. The fountain codec lives in Rust
     * (`min_node::intro_carrier`, reached through `min-ffi`); Kotlin reads
     * only the header, for the scan journal ([fountainFrame]).
     */
    const val FOUNTAIN_PREFIX = "MINC2:"

    /** `min_node::intro_carrier::QR_SYMBOL_BYTES` — card bytes per fountain frame. */
    private const val FOUNTAIN_SYMBOL_BYTES = 416

    /** `QR_FOUNTAIN_LOOP_FACTOR` — distinct frames the loop shows per source frame. */
    private const val FOUNTAIN_LOOP_FACTOR = 2

    /** Digest, card length, RaptorQ payload id: the fountain frame's header. */
    private const val FOUNTAIN_HEADER = DIGEST_LEN + 2 + 4

    /** A fountain frame's place in its loop: the symbol id and the loop length. */
    data class FountainFrame(val index: Int, val loop: Int)

    /** The header of a fountain frame, or `null` for anything else; nothing is decoded. */
    fun fountainFrame(text: String): FountainFrame? {
        if (!text.startsWith(FOUNTAIN_PREFIX)) return null
        val raw = Base45.decode(text.substring(FOUNTAIN_PREFIX.length)) ?: return null
        if (raw.size != FOUNTAIN_HEADER + FOUNTAIN_SYMBOL_BYTES) return null
        val len = ((raw[DIGEST_LEN].toInt() and 0xFF) shl 8) or (raw[DIGEST_LEN + 1].toInt() and 0xFF)
        if (len == 0) return null
        val esi = ((raw[DIGEST_LEN + 3].toInt() and 0xFF) shl 16) or
            ((raw[DIGEST_LEN + 4].toInt() and 0xFF) shl 8) or (raw[DIGEST_LEN + 5].toInt() and 0xFF)
        val loop = (len + FOUNTAIN_SYMBOL_BYTES - 1) / FOUNTAIN_SYMBOL_BYTES * FOUNTAIN_LOOP_FACTOR
        return if (esi < loop) FountainFrame(esi, loop) else null
    }

    /** The frames of [card], in order. */
    fun frames(card: ByteArray): List<String> {
        val chunks = card.toList().chunked(CHUNK_BYTES).map { it.toByteArray() }
        require(chunks.size in 1..MAX_FRAMES) { "card of ${card.size} B does not fit $MAX_FRAMES frames" }
        val digest = digestOf(card)
        return chunks.mapIndexed { i, chunk -> encode(Frame(chunks.size, i, digest, chunk)) }
    }

    fun encode(frame: Frame): String =
        PREFIX + Base45.encode(
            byteArrayOf(frame.total.toByte(), frame.index.toByte()) + frame.digest + frame.chunk,
        )

    /** A frame of ours, or `null` for any other QR or a malformed one. */
    fun parse(text: String): Frame? {
        if (!text.startsWith(PREFIX)) return null
        val raw = Base45.decode(text.substring(PREFIX.length)) ?: return null
        if (raw.size <= HEADER_LEN || raw.size > HEADER_LEN + MAX_CHUNK_BYTES) return null
        val total = raw[0].toInt() and 0xFF
        val index = raw[1].toInt() and 0xFF
        if (total !in 1..MAX_FRAMES || index >= total) return null
        return Frame(
            total = total,
            index = index,
            digest = raw.copyOfRange(2, HEADER_LEN),
            chunk = raw.copyOfRange(HEADER_LEN, raw.size),
        )
    }

    internal fun digestOf(card: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(card).copyOf(DIGEST_LEN)
}

/** Base45 (RFC 9285): bytes in the QR alphanumeric alphabet. */
object Base45 {
    private const val ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ \$%*+-./:"
    private const val BASE = 45

    fun encode(bytes: ByteArray): String = buildString {
        var i = 0
        while (i + 1 < bytes.size) {
            var n = (bytes[i].toInt() and 0xFF) * 256 + (bytes[i + 1].toInt() and 0xFF)
            repeat(3) {
                append(ALPHABET[n % BASE])
                n /= BASE
            }
            i += 2
        }
        if (i < bytes.size) {
            val n = bytes[i].toInt() and 0xFF
            append(ALPHABET[n % BASE])
            append(ALPHABET[n / BASE])
        }
    }

    /** `null` when [text] is not Base45. */
    fun decode(text: String): ByteArray? {
        if (text.length % 3 == 1) return null
        val out = java.io.ByteArrayOutputStream(text.length / 3 * 2 + 1)
        var i = 0
        while (i < text.length) {
            val group = minOf(3, text.length - i)
            var n = 0
            var scale = 1
            for (j in 0 until group) {
                val digit = ALPHABET.indexOf(text[i + j])
                if (digit < 0) return null
                n += digit * scale
                scale *= BASE
            }
            if (group == 3) {
                if (n > 0xFFFF) return null
                out.write(n shr 8)
                out.write(n and 0xFF)
            } else {
                if (n > 0xFF) return null
                out.write(n)
            }
            i += group
        }
        return out.toByteArray()
    }
}

/**
 * Collects frames into a card. Two phones may show at once, so frames are
 * kept per card digest, a few cards at most.
 */
class IntroQrAssembler {
    sealed interface Offer {
        /** Not a frame of ours, or one that disagrees with its card. */
        data object Ignored : Offer
        data class Progress(val received: Int, val total: Int) : Offer
        class Complete(val card: ByteArray) : Offer

        /** Every frame arrived, but the bytes do not match the digest. */
        data object Corrupt : Offer
    }

    private class Card(val total: Int) {
        val chunks = arrayOfNulls<ByteArray>(total)
        var received = 0
    }

    private val cards = LinkedHashMap<String, Card>()

    fun offer(text: String): Offer {
        val frame = IntroQr.parse(text) ?: return Offer.Ignored
        val key = frame.digest.joinToString("") { "%02x".format(it) }
        val card = cards.getOrPut(key) {
            if (cards.size >= MAX_CARDS) cards.remove(cards.keys.first())
            Card(frame.total)
        }
        if (card.total != frame.total) return Offer.Ignored
        if (card.chunks[frame.index] == null) {
            card.chunks[frame.index] = frame.chunk
            card.received++
        }
        if (card.received < card.total) return Offer.Progress(card.received, card.total)

        cards.remove(key)
        val bytes = card.chunks.fold(ByteArray(0)) { acc, chunk -> acc + chunk!! }
        return if (IntroQr.digestOf(bytes).contentEquals(frame.digest)) Offer.Complete(bytes) else Offer.Corrupt
    }

    private companion object {
        /** Cards collected at once: phones showing side by side. */
        const val MAX_CARDS = 4
    }
}
