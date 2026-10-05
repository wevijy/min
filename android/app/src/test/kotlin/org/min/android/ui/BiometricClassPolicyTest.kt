// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-213 (AUDIT-3, LOW): the app lock and the recovery-phrase gate let
 * BIOMETRIC_WEAK through. Class 2 biometrics include face unlock that a
 * photo can fool; behind it sit the whole app and the recovery phrase.
 * Only Class 3 (BIOMETRIC_STRONG) opens a gate now, and every check and
 * prompt reads one constant, so the availability check and the prompt
 * cannot disagree.
 *
 * Instrument: [MainSourceTree] over the main tree; the verdict carries the
 * count of biometric call sites it read.
 */
class BiometricClassPolicyTest {

    private val site = Regex("""\b(canAuthenticate|setAllowedAuthenticators)\s*\(""")

    @Test
    fun every_biometric_gate_reads_the_strong_class_constant() {
        var sites = 0
        val offenders = mutableListOf<String>()
        for (file in MainSourceTree.files()) {
            val text = file.readText()
            val mask = MainSourceTree.masked(text)
            if (mask.contains("BIOMETRIC_WEAK")) {
                offenders += "${MainSourceTree.relative(file)} BIOMETRIC_WEAK"
            }
            for (m in site.findAll(mask)) {
                sites++
                val open = m.range.last
                val close = MainSourceTree.matching(mask, open)
                val args = if (close > open) mask.substring(open, close + 1) else ""
                if (!args.contains("GATE_BIOMETRICS")) {
                    offenders += "${MainSourceTree.relative(file)}:${MainSourceTree.lineAt(text, m.range.first)}"
                }
            }
        }
        // Three availability checks and two prompts at the time of writing.
        assertTrue("only $sites biometric call sites found — the pattern lost its shape", sites >= 5)
        assertEquals(
            "a biometric gate does not use GATE_BIOMETRICS (read $sites sites)",
            emptyList<String>(),
            offenders,
        )
    }

    @Test
    fun the_gate_constant_is_the_strong_class() {
        val mask = MainSourceTree.masked(MainSourceTree.file("ui/applock/LockGateScreen.kt").readText())
        assertTrue(
            "GATE_BIOMETRICS is not BIOMETRIC_STRONG",
            Regex("""GATE_BIOMETRICS\s*(:\s*Int\s*)?=\s*BiometricManager\.Authenticators\.BIOMETRIC_STRONG\b""")
                .containsMatchIn(mask),
        )
    }
}
