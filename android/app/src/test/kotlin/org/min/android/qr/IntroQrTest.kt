// SPDX-License-Identifier: Apache-2.0
package org.min.android.qr

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import com.google.zxing.qrcode.decoder.Mode
import com.google.zxing.qrcode.encoder.Encoder
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

/**
 * A contact card shown as a loop of QR frames: the reader collects the
 * frames in any order and hands the whole card on only when its digest
 * matches.
 */
class IntroQrTest {

    /** The largest card: fixed part 7090 B plus a 64 B name. */
    private fun card(seed: Int, len: Int = 7090 + 64): ByteArray = Random(seed).nextBytes(len)

    private fun collect(assembler: IntroQrAssembler, frames: List<String>): IntroQrAssembler.Offer? {
        var last: IntroQrAssembler.Offer? = null
        for (f in frames) {
            last = assembler.offer(f)
            if (last is IntroQrAssembler.Offer.Complete) return last
        }
        return last
    }

    @Test
    fun frames_in_any_order_with_repeats_give_the_card_back() {
        val card = card(1)
        val frames = IntroQr.frames(card)
        assertTrue("one frame cannot hold the card: ${frames.size}", frames.size > 1)
        val shuffled = (frames + frames.take(3)).shuffled(Random(7))
        val done = collect(IntroQrAssembler(), shuffled)
        assertTrue("not complete: $done", done is IntroQrAssembler.Offer.Complete)
        assertArrayEquals(card, (done as IntroQrAssembler.Offer.Complete).card)
    }

    @Test
    fun progress_counts_distinct_frames() {
        val frames = IntroQr.frames(card(2))
        val assembler = IntroQrAssembler()
        assertEquals(IntroQrAssembler.Offer.Progress(1, frames.size), assembler.offer(frames[0]))
        assertEquals(IntroQrAssembler.Offer.Progress(1, frames.size), assembler.offer(frames[0]))
        assertEquals(IntroQrAssembler.Offer.Progress(2, frames.size), assembler.offer(frames[1]))
    }

    @Test
    fun another_cards_frames_do_not_mix_in() {
        val mine = IntroQr.frames(card(3))
        val theirs = IntroQr.frames(card(4))
        // Two phones showing at once: every frame of ours, one short of theirs.
        val mixed = mine.zip(theirs).flatMap { (a, b) -> listOf(b, a) }.filterNot { it == theirs.last() }
        val done = collect(IntroQrAssembler(), mixed)
        assertTrue("not complete: $done", done is IntroQrAssembler.Offer.Complete)
        assertArrayEquals(card(3), (done as IntroQrAssembler.Offer.Complete).card)
    }

    @Test
    fun a_foreign_qr_is_ignored() {
        val assembler = IntroQrAssembler()
        assertEquals(IntroQrAssembler.Offer.Ignored, assembler.offer("min://contact?hash=00&name=x"))
        assertEquals(IntroQrAssembler.Offer.Ignored, assembler.offer("MINC1:not base45 at all!"))
        assertEquals(IntroQrAssembler.Offer.Ignored, assembler.offer("MINC1:"))
    }

    @Test
    fun a_card_whose_bytes_do_not_match_its_digest_is_refused_then_retried() {
        val card = card(5)
        val frames = IntroQr.frames(card)
        val bad = IntroQr.parse(frames[1])!!.let { f ->
            val chunk = f.chunk.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
            IntroQr.encode(f.copy(chunk = chunk))
        }
        val assembler = IntroQrAssembler()
        val corrupt = collect(assembler, listOf(bad) + frames.drop(1).filterIndexed { i, _ -> i != 0 } + frames[0])
        assertEquals(IntroQrAssembler.Offer.Corrupt, corrupt)
        // The next loop of the same frames is read cleanly.
        val done = collect(assembler, frames)
        assertTrue("not complete after the retry: $done", done is IntroQrAssembler.Offer.Complete)
        assertArrayEquals(card, (done as IntroQrAssembler.Offer.Complete).card)
    }

    /** TASK-397 shrank the chunk to 500 B; a phone on an older build still shows 900 B frames. */
    @Test
    fun frames_of_an_older_build_with_900_byte_chunks_still_assemble() {
        val card = card(9)
        val chunks = card.toList().chunked(IntroQr.MAX_CHUNK_BYTES).map { it.toByteArray() }
        val digest = IntroQr.digestOf(card)
        val frames = chunks.mapIndexed { i, c -> IntroQr.encode(IntroQr.Frame(chunks.size, i, digest, c)) }
        val done = collect(IntroQrAssembler(), frames)
        assertTrue("not complete: $done", done is IntroQrAssembler.Offer.Complete)
        assertArrayEquals(card, (done as IntroQrAssembler.Offer.Complete).card)
    }

    /** TASK-414 shrank the chunk to 420 B; a phone on the build before shows 15 frames of 500 B. */
    @Test
    fun frames_of_the_previous_build_with_500_byte_chunks_still_assemble() {
        val card = card(11)
        val chunks = card.toList().chunked(500).map { it.toByteArray() }
        assertEquals("frames of the previous build", 15, chunks.size)
        val digest = IntroQr.digestOf(card)
        val frames = chunks.mapIndexed { i, c -> IntroQr.encode(IntroQr.Frame(chunks.size, i, digest, c)) }
        val done = collect(IntroQrAssembler(), frames)
        assertTrue("not complete: $done", done is IntroQrAssembler.Offer.Complete)
        assertArrayEquals(card, (done as IntroQrAssembler.Offer.Complete).card)
    }

    /**
     * TASK-414: at 420 B the largest card takes 18 frames (17 before
     * TASK-595 put a 32 B secret into it), so a card that grows by a
     * kilobyte must still split and
     * assemble, not throw on the screen that shows it.
     */
    @Test
    fun a_card_a_kilobyte_larger_than_today_still_fits() {
        assertEquals("frames of the largest card", 18, IntroQr.frames(card(12)).size)
        val grown = card(13, 7090 + 64 + 1000)
        val frames = IntroQr.frames(grown)
        assertTrue("${frames.size} frames", frames.size <= IntroQr.MAX_FRAMES)
        val done = collect(IntroQrAssembler(), frames.shuffled(Random(14)))
        assertTrue("not complete: $done", done is IntroQrAssembler.Offer.Complete)
        assertArrayEquals(grown, (done as IntroQrAssembler.Offer.Complete).card)
    }

    /**
     * TASK-396 follow-up (security review): one "in person" scan must not
     * verify a card spliced from two. Frames of another card carry its own
     * digest and never fill this one; a frame that claims this card's digest
     * but carries another card's chunk fails the digest and is refused.
     */
    @Test
    fun a_card_spliced_from_two_cards_in_one_session_is_refused() {
        val mine = card(10)
        val theirs = card(11)
        val mineFrames = IntroQr.frames(mine)
        val theirFrames = IntroQr.frames(theirs)
        assertEquals(mineFrames.size, theirFrames.size)

        // Half of each card, as two phones shown in turn.
        val assembler = IntroQrAssembler()
        val half = mineFrames.size / 2
        val mixed = mineFrames.take(half) + theirFrames.drop(half)
        val last = collect(assembler, mixed)
        assertTrue("a mix completed: $last", last is IntroQrAssembler.Offer.Progress)

        // A forged frame: this card's digest, the other card's chunk.
        val forged = mineFrames.indices.map { i ->
            if (i < half) {
                mineFrames[i]
            } else {
                val f = IntroQr.parse(theirFrames[i])!!
                IntroQr.encode(f.copy(digest = IntroQr.digestOf(mine)))
            }
        }
        assertEquals(IntroQrAssembler.Offer.Corrupt, collect(IntroQrAssembler(), forged))
    }

    @Test
    fun a_frame_uses_only_the_qr_alphanumeric_alphabet() {
        val alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ \$%*+-./:"
        for (f in IntroQr.frames(card(6))) {
            val stray = f.filterNot { it in alphabet }
            assertEquals("characters outside the alphanumeric mode: '$stray'", "", stray)
        }
    }

    @Test
    fun base45_matches_the_rfc_9285_vectors() {
        val vectors = mapOf("AB" to "BB8", "Hello!!" to "%69 VD92EX0", "base-45" to "UJCLQE7W581")
        for ((plain, coded) in vectors) {
            assertEquals(coded, Base45.encode(plain.toByteArray()))
            assertArrayEquals(plain.toByteArray(), Base45.decode(coded))
        }
        assertNull("a value over 65535 is not Base45", Base45.decode("GGW"))
        assertNull("a lone trailing character is not Base45", Base45.decode("BB8A"))
        assertNull("a character outside the alphabet", Base45.decode("bb8"))
    }

    /**
     * The instrument the screen depends on: the encoder picks the
     * alphanumeric mode, the frame decodes back to itself through zxing, and
     * its version is read off the encoder. The ceiling is pre-registered:
     * version 23 at level H (109 modules, TASK-397: the logo needs H;
     * TASK-414: 420 B frames), 5 px per module on a 640 px image.
     */
    @Test
    fun a_frame_survives_zxing_and_stays_within_version_23_at_level_h() {
        val frames = IntroQr.frames(card(8))
        for (f in frames) {
            val code = Encoder.encode(f, ErrorCorrectionLevel.H)
            assertEquals(Mode.ALPHANUMERIC, code.mode)
            assertTrue("version ${code.version.versionNumber} of ${f.length} characters", code.version.versionNumber <= 23)
        }
        val size = 640
        val matrix = QRCodeWriter().encode(frames[0], BarcodeFormat.QR_CODE, size, size)
        val pixels = IntArray(size * size) { i -> if (matrix[i % size, i / size]) 0xFF000000.toInt() else -1 }
        val read = QRCodeReader().decode(BinaryBitmap(HybridBinarizer(RGBLuminanceSource(size, size, pixels))))
        assertEquals(frames[0], read.text)
    }
}
