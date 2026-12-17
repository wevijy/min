// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * `KEY-MATERIAL-TO-IME-NO-PASSWORD-KEYBOARD` — a field through which key material passes
 * must ask the IME not to remember what is typed.
 *
 * The measurement that the entry is based on: `PasswordVisualTransformation` was on
 * five fields, `KeyboardOptions(keyboardType = …Password)` — on two, and both
 * were numeric PINs. Four alphanumeric secrets (the backup password, the
 * recovery password on two screens and the BIP39 mnemonic) were masked only
 * visually, and the mnemonic field had neither masking nor `keyboardOptions`
 * at all. The difference matters: `PasswordVisualTransformation` changes the RENDERING
 * and does not set `TYPE_TEXT_VARIATION_PASSWORD`, and learning / suggestions in a
 * third-party keyboard are switched off exactly by that flag.
 *
 * The rule enumerates, rather than naming sites: a new masked field
 * will turn red here by itself. The instrument is the source text ([MainSourceTree]): the
 * `@Composable` call attribute cannot be read by executing it in a plain JVM.
 *
 * What this test does NOT assert: how a particular IME treats
 * `TYPE_TEXT_VARIATION_PASSWORD`. That is its decision, and it is `UNCONFIRMED` —
 * it is checked only on a device with that particular keyboard.
 */
class SecretInputPolicyTest {

    private data class FieldCall(val where: String, val args: String)

    /** The opening bracket of each `*TextField(` call in the main sources (TASK-803: `MinTextField` too). */
    private val callHead = Regex("""\b(?:Outlined|Basic|Min)?TextField\s*\(""")

    /**
     * Parse each text-field call into its balanced list of
     * arguments. Returns the parsed calls and the count of unparsed ones: the second
     * must be zero, otherwise "no violations" would mean "the parser did not get through".
     */
    private fun parseFields(): Pair<List<FieldCall>, Int> {
        val parsed = mutableListOf<FieldCall>()
        var unbalanced = 0
        for (file in MainSourceTree.files()) {
            val text = file.readText()
            val mask = MainSourceTree.masked(text)
            for (m in callHead.findAll(mask)) {
                val open = m.range.last
                val close = MainSourceTree.matching(mask, open)
                if (close < 0) {
                    unbalanced++
                    continue
                }
                val line = MainSourceTree.lineAt(text, m.range.first)
                parsed += FieldCall(
                    where = "${MainSourceTree.relative(file)}:$line",
                    args = mask.substring(open + 1, close),
                )
            }
        }
        return parsed to unbalanced
    }

    private fun asksImeNotToLearn(args: String): Boolean =
        args.contains("KeyboardType.Password") || args.contains("KeyboardType.NumberPassword")

    @Test
    fun the_parser_sees_every_text_field_in_the_tree() {
        // Power against an independent count: as many call heads as are visible in the
        // mask must be parsed. A mismatch is read as "the balancer did not get through",
        // not as "there are fewer fields now".
        val (parsed, unbalanced) = parseFields()
        val heads = MainSourceTree.files().sumOf { file ->
            Regex("""TextField\s*\(""").findAll(MainSourceTree.masked(file.readText())).count()
        }
        assertEquals("calls with an unparsed argument list", 0, unbalanced)
        assertEquals("calls parsed vs. call heads found", heads, parsed.size)
        assertTrue("fields are not visible at all: the probe looks in the wrong place (${parsed.size})", parsed.size >= 15)
    }

    @Test
    fun every_masked_field_also_sets_a_password_keyboard_type() {
        val (parsed, _) = parseFields()
        val masked = parsed.filter { it.args.contains("PasswordVisualTransformation()") }

        // The count of what was examined: zero masked fields would mean that the
        // template is outdated, not that there are no secrets in the tree.
        assertTrue("no masked field found: the pattern is outdated", masked.isNotEmpty())
        // …and it is also checked against an independent count over the whole text: a site
        // that did not get into any parsed call will be exposed here.
        val standalone = MainSourceTree.files().sumOf { file ->
            MainSourceTree.countOf(
                MainSourceTree.masked(file.readText()),
                "PasswordVisualTransformation()",
            )
        }
        assertEquals("masking sites in the text vs. those that reached the parse", standalone, masked.size)

        val offenders = masked.filterNot { asksImeNotToLearn(it.args) }.map { it.where }
        assertEquals(
            "masking without keyboardType: the secret goes into the IME dictionary " +
                "(masked fields examined: ${masked.size}): $offenders",
            emptyList<String>(),
            offenders,
        )
    }

    @Test
    fun the_mnemonic_field_asks_the_ime_not_to_learn_although_it_is_not_masked() {
        // The only secret that the rule above does not see BY CONSTRUCTION:
        // 24 words are not typed blind, so the field has no masking and will not have any,
        // but the phrase remains the identity's master secret.
        val (parsed, _) = parseFields()
        val mnemonic = parsed.filter { it.args.contains("R.string.backup_mnem_label") }
        assertEquals("exactly one mnemonic input field in the tree: $mnemonic", 1, mnemonic.size)
        assertTrue(
            "BIP39 mnemonic field without keyboardType (${mnemonic[0].where}): " +
                "the words go into the keyboard dictionary",
            asksImeNotToLearn(mnemonic[0].args),
        )
    }
}
