// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * `BLE-PREPARED-WRITE-UNHANDLED`, the remaining coverage.
 *
 * The decision on what to do with a prepared fragment is already made in the pure
 * [preparedWriteDisposition] and covered by [BleRadioDecisionsTest]. Not covered was
 * the REPLY: `sendResponse(GATT_REQUEST_NOT_SUPPORTED)` in both write callbacks and
 * the unconditional reply in `onExecuteWrite`. It sits on `BluetoothGattServer` —
 * an Android-framework final class; on plain JVM it is a stub, and neither mockk nor
 * Robolectric is in the project, so exercising it means bringing up a device.
 *
 * So the instrument is the source text ([MainSourceTree]), the same one and for the same
 * reason as [org.min.android.ui.PlaintextUiStatePolicyTest]. The limit of
 * the instrument is named honestly: it is a text parser, not a GATT stack. It asserts
 * "the reply is in the code and sits where it must", not "the controller received it".
 * So each verdict comes with a count of what was examined: zero must read as
 * "the pattern does not know the shape", not as "no violations".
 *
 * What it catches: silence instead of a reply. A client that started a long write waits
 * for the ATT timeout — the symptom "BLE sometimes hangs", diagnosable only on a
 * device.
 */
class BlePreparedWriteResponseTest {

    private val mask by lazy {
        MainSourceTree.masked(MainSourceTree.file("service/BleRadioManager.kt").readText())
    }

    /** `override fun <name>(<params>)` — no parameters with parentheses here. */
    private val overrides = Regex("""override fun (\w+)\(([^)]*)\)""")

    private val guard = "preparedWriteDisposition(preparedWrite)"

    /** Body of a function/branch: from the first `{` after [at] to the matching `}`. */
    private fun bodyAt(at: Int): IntRange {
        val open = mask.indexOf('{', at)
        assertTrue("block body not found at offset $at", open >= 0)
        val close = MainSourceTree.matching(mask, open)
        assertTrue("block body is not closed (offset $open)", close > open)
        return open..close
    }

    /** Name and offset of the signature of each override that takes `preparedWrite`. */
    private fun sitesTakingPreparedWrite(): List<Pair<String, Int>> =
        overrides.findAll(mask)
            .filter { it.groupValues[2].contains("preparedWrite") }
            .map { it.groupValues[1] to it.range.first }
            .toList()

    /**
     * Both callbacks that receive `preparedWrite` ask
     * [preparedWriteDisposition] and on refusal REPLY
     * `GATT_REQUEST_NOT_SUPPORTED`, rather than returning silently.
     */
    @Test
    fun both_write_callbacks_answer_a_prepared_write_with_request_not_supported() {
        val sites = sitesTakingPreparedWrite()

        // Power against an independent count: calls to the disposition must
        // be exactly as many as there are callbacks that receive it. Read a mismatch
        // as "the pattern does not know the shape" or "a callback without a gate appeared".
        assertEquals(
            "callbacks with a preparedWrite parameter",
            listOf("onCharacteristicWriteRequest", "onDescriptorWriteRequest"),
            sites.map { it.first }.sorted(),
        )
        assertEquals(
            "preparedWriteDisposition references vs. callback count",
            sites.size,
            MainSourceTree.countOf(mask, guard),
        )

        var checked = 0
        val offenders = mutableListOf<String>()
        for ((name, at) in sites) {
            checked++
            val body = bodyAt(at)
            val guardAt = mask.indexOf(guard, body.first)
            if (guardAt !in body) {
                offenders += "$name: disposition not checked in the body"
                continue
            }
            val branch = bodyAt(guardAt).let { mask.substring(it.first, it.last + 1) }
            when {
                !branch.contains("GATT_REQUEST_NOT_SUPPORTED") ->
                    offenders += "$name: refusal without GATT_REQUEST_NOT_SUPPORTED"
                !branch.contains("sendResponse") ->
                    offenders += "$name: status present but no sendResponse"
                !branch.contains("return") ->
                    offenders += "$name: refusal without return — the fragment reaches processing"
                else -> Unit
            }
        }
        assertEquals("callbacks examined", 2, checked)
        assertEquals("prepared write left without a response: $offenders", emptyList<String>(), offenders)
    }

    /**
     * `onExecuteWrite` replies ALWAYS. We do not queue anything (each
     * fragment is rejected above), but EXECUTE arrives anyway, and the reply to it
     * must not be placed under a condition.
     */
    @Test
    fun on_execute_write_answers_unconditionally() {
        val at = mask.indexOf("override fun onExecuteWrite")
        assertTrue("no onExecuteWrite: the probe looks in the wrong place (callback moved?)", at >= 0)

        val body = bodyAt(at).let { mask.substring(it.first, it.last + 1) }
        assertEquals("EXECUTE responses in the body", 1, MainSourceTree.countOf(body, "sendResponse"))
        assertEquals(
            "EXECUTE response must be unconditional, so the body has zero conditions",
            0,
            MainSourceTree.countOf(body, "if ("),
        )
    }
}
