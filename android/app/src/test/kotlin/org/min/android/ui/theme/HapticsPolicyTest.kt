// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import android.os.Build
import android.view.HapticFeedbackConstants
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-658: touch feedback has one owner, `ui/theme/Haptics.kt`, the way
 * motion has `Motion.kt`. A call site names its event ([MinHaptic]); what the
 * event feels like is decided once.
 *
 * Three ways around the vocabulary are refused: a direct
 * `performHapticFeedback`, Compose's `LocalHapticFeedback`, and a `Vibrator`
 * (which also ignores the system's touch-feedback switch). A fourth is quiet:
 * `combinedClickable` plays its own long-press haptic unless told not to, so
 * one with `onLongClick` must pass `hapticFeedbackEnabled = false` and play
 * the event itself.
 *
 * Reads source text with comments and strings masked ([MainSourceTree]),
 * prints what it examined and carries live controls.
 */
class HapticsPolicyTest {

    private val owner = "ui/theme/Haptics.kt"

    /** Feedback that bypasses the vocabulary wherever it is written. */
    private val bypass = Regex("""\bperformHapticFeedback\s*\(|\bLocalHapticFeedback\b|\bVibrator(Manager)?\b|\bVIBRATOR(_MANAGER)?_SERVICE\b""")

    private val longPressClickable = Regex("""\bcombinedClickable\s*\(""")

    private val plays = Regex("""\.play\s*\(\s*MinHaptic\.""")

    @Test
    fun haptics_come_from_the_theme() {
        var files = 0
        var clickables = 0
        var played = 0
        val offenders = mutableListOf<String>()
        for (file in MainSourceTree.files()) {
            files++
            val rel = MainSourceTree.relative(file)
            if (rel == owner) continue
            val text = file.readText()
            val mask = MainSourceTree.masked(text)
            played += plays.findAll(mask).count()
            clickables += offendersIn(mask) { at, what -> offenders += "$rel:${MainSourceTree.lineAt(text, at)} $what" }
        }
        println("HapticsPolicyTest: $files files, $clickables long-press clickables, $played vocabulary plays outside $owner")

        // Live controls: each banned form is seen, each allowed form passes.
        val banned = listOf(
            "view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)",
            "val h = LocalHapticFeedback.current",
            "val v = context.getSystemService(Vibrator::class.java)",
            "Modifier.combinedClickable(onLongClick = { open() }, onClick = { })",
        )
        banned.forEach { sample -> assertTrue("the matcher is blind to `$sample`", hasOffence(sample)) }
        val allowed = listOf(
            "haptics.play(MinHaptic.Send)",
            "Modifier.combinedClickable(hapticFeedbackEnabled = false, onLongClick = { }, onClick = { })",
            "Modifier.combinedClickable(onClick = { })",
        )
        allowed.forEach { sample -> assertTrue("the matcher flags allowed `$sample`", !hasOffence(sample)) }

        assertTrue("the walk read too few files ($files)", files >= MIN_FILES)
        assertTrue("the walk saw too few long-press clickables ($clickables) — the matcher is blind", clickables >= MIN_CLICKABLES)
        assertTrue("the walk saw too few vocabulary plays ($played) — the events went unwired", played >= MIN_PLAYS)
        assertEquals("haptics outside $owner (of $files files)", emptyList<String>(), offenders)
    }

    /** Every event plays a constant the platform knows, on old and new releases alike. */
    @Test
    fun every_event_maps_to_a_constant_on_every_supported_release() {
        val newest = Build.VERSION_CODES.UPSIDE_DOWN_CAKE
        for (event in MinHaptic.entries) {
            val old = MinHaptics.constantFor(event, sdk = MIN_SDK)
            assertTrue("$event on API $MIN_SDK plays $old, newer than the release", old in OLD_CONSTANTS)
            MinHaptics.constantFor(event, sdk = newest)
        }
        assertEquals(HapticFeedbackConstants.LONG_PRESS, MinHaptics.constantFor(MinHaptic.MessageMenu, sdk = newest))
        assertEquals(HapticFeedbackConstants.GESTURE_THRESHOLD_ACTIVATE, MinHaptics.constantFor(MinHaptic.SwipeThreshold, sdk = newest))
        assertEquals(HapticFeedbackConstants.REJECT, MinHaptics.constantFor(MinHaptic.Failure, sdk = newest))
    }

    private fun hasOffence(sample: String): Boolean {
        var found = false
        offendersIn(sample) { _, _ -> found = true }
        return found
    }

    /** Reports each offence in [mask]; returns how many long-press clickables it examined. */
    private fun offendersIn(mask: String, report: (Int, String) -> Unit): Int {
        for (m in bypass.findAll(mask)) {
            if (isImport(mask, m.range.first)) continue
            report(m.range.first, "`${m.value.trimEnd('(', ' ')}` bypasses MinHaptics")
        }
        var clickables = 0
        for (m in longPressClickable.findAll(mask)) {
            val close = MainSourceTree.matching(mask, m.range.last)
            val args = if (close < 0) mask.substring(m.range.last) else mask.substring(m.range.last, close + 1)
            if (!Regex("""\bonLongClick\s*=""").containsMatchIn(args)) continue
            clickables++
            if (!Regex("""\bhapticFeedbackEnabled\s*=\s*false\b""").containsMatchIn(args)) {
                report(m.range.first, "combinedClickable with onLongClick plays the library's own haptic")
            }
        }
        return clickables
    }

    private fun isImport(mask: String, at: Int): Boolean {
        val lineStart = mask.lastIndexOf('\n', at) + 1
        return mask.substring(lineStart, at).trimStart().startsWith("import ")
    }

    private companion object {
        const val MIN_FILES = 100

        /** The minSdk of the app. */
        const val MIN_SDK = 29

        /**
         * Long-press clickables on 2026-12-07: two bubble, two chat-row. The
         * Nearby pill's went with its switch (TASK-579).
         */
        const val MIN_CLICKABLES = 4

        /** Vocabulary plays wired by TASK-658; fewer means an event lost its call. */
        const val MIN_PLAYS = 12

        /** Constants that exist on API 29. */
        val OLD_CONSTANTS = setOf(
            HapticFeedbackConstants.LONG_PRESS,
            HapticFeedbackConstants.VIRTUAL_KEY,
            HapticFeedbackConstants.KEYBOARD_TAP,
            HapticFeedbackConstants.CONTEXT_CLICK,
        )
    }
}
