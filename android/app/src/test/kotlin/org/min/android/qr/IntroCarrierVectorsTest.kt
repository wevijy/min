// SPDX-License-Identifier: Apache-2.0
package org.min.android.qr

import java.io.File
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.uri.IntroUri

/**
 * TASK-458: the desktop peer (`min card-show`) carries a card with
 * `min_node::intro_carrier`, a second codec of [IntroUri] and [IntroQr].
 * Both are held to one corpus, `crates/min-node/src/intro_carrier/vectors.txt`;
 * the Rust tests check theirs against it, this test checks ours. A change on
 * one side alone goes red on that side.
 */
class IntroCarrierVectorsTest {

    private val lines: List<String> by lazy {
        val file = File("../../crates/min-node/src/intro_carrier/vectors.txt")
        assertTrue("no corpus at ${file.absolutePath} — the probe looks in the wrong place", file.isFile)
        file.readLines()
    }

    private fun values(key: String): List<String> =
        lines.filter { it.startsWith("$key=") }.map { it.substringAfter("$key=") }

    private val card: ByteArray by lazy {
        val hex = values("card").single()
        ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    }

    @Test
    fun the_corpus_is_whole() {
        // A corpus that lost its lines would compare nothing.
        assertEquals(1001, card.size)
        assertEquals(1, values("link").size)
        assertEquals(3, values("frame").size)
    }

    @Test
    fun the_link_matches_the_corpus() {
        val link = values("link").single()
        assertEquals(link, IntroUri.build(card))
        assertArrayEquals(card, IntroUri.parse(link))
    }

    @Test
    fun the_frames_match_the_corpus_and_assemble() {
        val frames = values("frame")
        assertEquals(frames, IntroQr.frames(card))
        val assembler = IntroQrAssembler()
        val done = frames.reversed().map(assembler::offer).last()
        assertTrue("not complete: $done", done is IntroQrAssembler.Offer.Complete)
        assertArrayEquals(card, (done as IntroQrAssembler.Offer.Complete).card)
    }

    /**
     * TASK-637: the fountain loop is made and assembled in Rust (`min-ffi`);
     * Kotlin reads only each frame's place in the loop, for the scan journal.
     */
    @Test
    fun fountain_frames_of_the_corpus_name_their_place_in_the_loop() {
        val frames = values("fountain_frame")
        assertEquals(6, frames.size)
        frames.forEachIndexed { i, f ->
            assertEquals(IntroQr.FountainFrame(index = i, loop = 6), IntroQr.fountainFrame(f))
        }
        assertEquals("an old frame is not a fountain one", null, IntroQr.fountainFrame(values("frame").first()))
        assertEquals(null, IntroQr.fountainFrame(frames.first().dropLast(3)))
    }
}

