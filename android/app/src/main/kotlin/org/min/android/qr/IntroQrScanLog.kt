// SPDX-License-Identifier: Apache-2.0
package org.min.android.qr

/**
 * TASK-637: what one camera scan of a card loop saw, for the journal. The
 * field round of 2026-11-29 took a minute or more to assemble a card and
 * the reports held no line about it, so nobody could say which frames the
 * camera missed or how often.
 *
 * Counts every decoded QR text, the frames of ours among them, the
 * distinct and repeated frames, and how many times each frame index was
 * seen — a zero names a frame never caught. [line] reports it with the
 * time since the first frame of ours and the frames the loop showed in
 * that time ([frameIntervalMs]), so the catch rate reads off the line.
 * Holds counts only, never card bytes.
 */
class IntroQrScanLog(private val frameIntervalMs: Long, private val now: () -> Long) {
    private var decodes = 0
    private var ours = 0
    private var firstAt: Long? = null
    private var total = 0
    private var seen = IntArray(0)

    /** One decoded QR text, whatever it holds. */
    fun decoded(text: String) {
        decodes++
        // TASK-637: a fountain frame counts by its place in the loop.
        val (index, of) = IntroQr.parse(text)?.let { it.index to it.total }
            ?: IntroQr.fountainFrame(text)?.let { it.index to it.loop }
            ?: return
        ours++
        if (firstAt == null) firstAt = now()
        if (of != total) {
            total = of
            seen = IntArray(total)
        }
        seen[index]++
    }

    /** Whether any frame of ours was seen, so a scan that saw none logs nothing. */
    val started: Boolean get() = ours > 0

    /** The journal line; [outcome] is `done`, `corrupt` or `gave up`. */
    fun line(outcome: String): String {
        val elapsed = firstAt?.let { now() - it } ?: 0L
        val distinct = seen.count { it > 0 }
        val shown = elapsed / frameIntervalMs + 1
        return "qr scan: $outcome after $elapsed ms, card of $total frames, " +
            "distinct $distinct, frames of ours $ours (duplicates ${ours - distinct}), " +
            "decodes $decodes, loop showed ~$shown frames, seen per frame ${seen.joinToString(",", "[", "]")}"
    }
}
