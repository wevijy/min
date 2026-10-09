// SPDX-License-Identifier: Apache-2.0
package org.min.android.nfc

import java.io.File
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * `NFC-CARD-ARMED-SURVIVES-BACKGROUNDING-AND-APPLOCK` — the process going to background
 * clears the "hand out the card" mode.
 *
 * The measurement this line was filed from: [MinCardHolder] is a process-global
 * `@Volatile`, `disarm` had 2 sites across the whole tree, and the only lifecycle
 * trigger was the `DisposableEffect(Unit).onDispose` of the NFC screen, that is,
 * DESTRUCTION of the composition, not backgrounding. The `ProcessLifecycleOwner`
 * observer's ON_STOP in `MinApp` at the same moment called
 * `AppContainer.lock()` and `lockNodeDekAsync()`, but `disarm()` did not. The phone
 * could stand behind the PIN gate while handing the card out to a hidden reader;
 * the price is named in the [MinCardHolder] docblock — the card links the address to
 * PHYSICAL presence.
 *
 * The rule is formulated through the same moment that wipes the DEK: **every**
 * process ON_STOP must lift the handout. It is checked by enumeration, not by
 * one fixed site.
 *
 * What the test does NOT claim: the half "`DisposableEffect(Unit)` does not fire
 * on backgrounding". That is Compose semantics; it was not checked on a device and
 * stays `UNCONFIRMED`; the fix does not depend on the answer — the process observer
 * closes the window regardless of whether the composition was destroyed or not.
 */
class CardArmLifecycleTest {

    @After
    fun clearHolder() {
        // The holder is process-global; the test must return it to the default, otherwise
        // a neighbouring test in the same JVM would see someone else's armed card.
        MinCardHolder.disarm()
    }

    // ── Runtime: the holder itself ──────────────────────────────────────────

    @Test
    fun the_holder_starts_disarmed_and_disarm_actually_clears_the_card() {
        assertFalse("default — do not hand out", MinCardHolder.isArmed)
        assertNull(MinCardHolder.armedCard())

        val card = byteArrayOf(0x4D, 0x49, 0x4E, 0x01)
        MinCardHolder.arm(card)
        assertTrue("armed", MinCardHolder.isArmed)
        assertArrayEquals(card, MinCardHolder.armedCard())

        MinCardHolder.disarm()
        // Proof of execution: the path "armed → disarmed" was traversed in full, not
        // "did not fail" — both states were read by the instrument.
        assertFalse("after disarm, handing out must stop", MinCardHolder.isArmed)
        assertNull("SELECT after disarm must get a refusal, not bytes", MinCardHolder.armedCard())
    }

    // ── Source text: who calls disarm and when ──────────────────────────
    //
    // The instrument is [MainSourceTree]. The `ProcessLifecycleOwner` observer and
    // `AndroidViewModel` cannot be brought up in plain JVM: ON_STOP is fired by the system, and
    // Robolectric is not in the module, and adding it for one rule is pointless.

    private val onStopHead = Regex("""\boverride\s+fun\s+onStop\s*\(\s*owner\s*:""")
    private val disarmCall = "MinCardHolder.disarm()"

    private data class Handler(val where: String, val body: String, val file: File)

    /** Body of `override fun onStop(owner: …)`: block or expression. */
    private fun handlers(): Pair<List<Handler>, Int> {
        val found = mutableListOf<Handler>()
        var unparsed = 0
        for (file in MainSourceTree.files()) {
            val text = file.readText()
            val mask = MainSourceTree.masked(text)
            for (m in onStopHead.findAll(mask)) {
                val paramOpen = mask.indexOf('(', m.range.first)
                val paramClose = MainSourceTree.matching(mask, paramOpen)
                if (paramClose < 0) {
                    unparsed++
                    continue
                }
                var j = paramClose + 1
                while (j < mask.length && mask[j].isWhitespace()) j++
                val body = when {
                    j >= mask.length -> null
                    mask[j] == '{' -> MainSourceTree.matching(mask, j)
                        .takeIf { it > 0 }?.let { mask.substring(j, it + 1) }
                    mask[j] == '=' -> mask.indexOf('\n', j)
                        .let { if (it < 0) mask.length else it }
                        .let { mask.substring(j, it) }
                    else -> null
                }
                if (body == null) {
                    unparsed++
                    continue
                }
                found += Handler(
                    where = "${MainSourceTree.relative(file)}:${MainSourceTree.lineAt(text, m.range.first)}",
                    body = body,
                    file = file,
                )
            }
        }
        return found to unparsed
    }

    /** Functions of the file whose block body clears the handout — for one-hop resolution. */
    private fun disarmingFunctions(mask: String): Set<String> {
        val names = mutableSetOf<String>()
        for (m in Regex("""\bfun\s+(\w+)\s*\(""").findAll(mask)) {
            val open = mask.indexOf('(', m.range.first)
            val close = MainSourceTree.matching(mask, open)
            if (close < 0) continue
            val brace = mask.indexOf('{', close)
            if (brace < 0) continue
            val end = MainSourceTree.matching(mask, brace)
            if (end < 0) continue
            if (mask.substring(brace, end).contains(disarmCall)) names += m.groupValues[1]
        }
        return names
    }

    @Test
    fun the_scanner_sees_the_process_lifecycle_handlers_and_the_disarm_sites() {
        val (found, unparsed) = handlers()
        val disarmSites = MainSourceTree.files().sumOf {
            MainSourceTree.countOf(MainSourceTree.masked(it.readText()), disarmCall)
        }
        // The count of the examined: both zero handlers and zero `disarm` sites
        // read as "the template does not know the shape", not as "there are no violations".
        assertEquals("onStop handlers with an unparsed body", 0, unparsed)
        assertTrue("no ON_STOP process found — the template is outdated", found.isNotEmpty())
        assertTrue("no call to $disarmCall found — the template is outdated", disarmSites > 0)
    }

    @Test
    fun every_process_stop_handler_is_registered_on_the_process_lifecycle() {
        // `onStop(owner:)` is the signature of an observer, not an Activity. If such an
        // observer is attached to something other than the process, the rule below would
        // guard the wrong
        // pair: it would fire at a different moment.
        val (found, _) = handlers()
        val offenders = found.filterNot {
            MainSourceTree.masked(it.file.readText())
                .contains("ProcessLifecycleOwner.get().lifecycle.addObserver(")
        }.map { it.where }
        assertEquals(
            "onStop observer is not on ProcessLifecycleOwner — the trigger moment differs: $offenders",
            emptyList<String>(),
            offenders,
        )
    }

    @Test
    fun every_process_stop_handler_disarms_the_card_holder() {
        val (found, _) = handlers()
        val offenders = mutableListOf<String>()
        for (h in found) {
            val direct = h.body.contains(disarmCall)
            val viaHelper = disarmingFunctions(MainSourceTree.masked(h.file.readText()))
                .any { Regex("""\b$it\s*\(""").containsMatchIn(h.body) }
            if (!direct && !viaHelper) offenders += h.where
        }
        assertEquals(
            "the process going to the background does not stop card handing out: the phone is locked " +
                "will keep handing it to a hidden reader " +
                "(handlers examined: ${found.size}): $offenders",
            emptyList<String>(),
            offenders,
        )
    }

    // ── TASK-213: race "card assembled — already in background" ─────────────────────
    //
    // `startShowing` assembled the card on IO and armed the holder on return.
    // An ON_STOP arriving during assembly cleared the empty holder, after which the coroutine
    // armed it already in the background — a window the rule above does not see.
    // Arming now goes through [MinCardHolder.armAfter]: the check "process in the foreground"
    // and the `arm` itself go as one step on the same
    // thread that delivers ON_STOP.

    @Test
    fun a_card_built_while_the_process_went_to_background_is_not_armed() = runTest {
        var foreground = true
        val armed = MinCardHolder.armAfter(
            build = {
                // ON_STOP during assembly: the process went to background, the observer
                // cleared the holder.
                foreground = false
                MinCardHolder.disarm()
                byteArrayOf(0x4D, 0x49, 0x4E, 0x01)
            },
            inForeground = { foreground },
        )
        assertFalse("the build finished in the background — must not arm", armed)
        assertFalse(MinCardHolder.isArmed)
    }

    @Test
    fun a_card_built_in_the_foreground_is_armed() = runTest {
        // Control arm: without going to background, the same path arms the holder.
        val card = byteArrayOf(0x4D, 0x49, 0x4E, 0x02)
        assertTrue(MinCardHolder.armAfter(build = { card }, inForeground = { true }))
        assertArrayEquals(card, MinCardHolder.armedCard())
    }

    @Test
    fun a_failed_build_arms_nothing() = runTest {
        assertFalse(MinCardHolder.armAfter(build = { null }, inForeground = { true }))
        assertFalse(MinCardHolder.isArmed)
    }

    @Test
    fun nothing_outside_the_holder_arms_it_directly() {
        // A direct `arm(` bypassing [MinCardHolder.armAfter] brings the race back.
        val direct = Regex("""\bMinCardHolder\.arm\s*\(""")
        var files = 0
        val offenders = mutableListOf<String>()
        for (file in MainSourceTree.files()) {
            files++
            val text = file.readText()
            for (m in direct.findAll(MainSourceTree.masked(text))) {
                offenders += "${MainSourceTree.relative(file)}:${MainSourceTree.lineAt(text, m.range.first)}"
            }
        }
        assertTrue("files read: $files — tree not found", files > 50)
        assertEquals("the card is armed bypassing armAfter (files: $files)", emptyList<String>(), offenders)
    }
}
