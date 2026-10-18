// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.backup

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.min.android.R

/**
 * TASK-390: the restore dialog refuses any phrase that is not 24 words with
 * its own message, before the backup is opened; the generic "wrong password
 * or words" would send the owner of a 12-word phrase after the password.
 */
class PhraseWordCountTest {

    private val twelve =
        "legal winner thank year wave sausage worth useful legal winner thank yellow"
    private val twentyFour = List(23) { "abandon" }.plus("art").joinToString(" ")

    @Test
    fun a_12_word_phrase_gets_the_length_message() {
        assertEquals(R.string.backup_phrase_24_only, phraseLengthRefusal(twelve))
    }

    @Test
    fun other_lengths_get_the_length_message() {
        for (n in listOf(1, 18, 23, 25)) {
            val words = List(n) { "abandon" }.joinToString(" ")
            assertEquals("$n words", R.string.backup_phrase_24_only, phraseLengthRefusal(words))
        }
    }

    @Test
    fun a_24_word_phrase_passes_whatever_the_spacing() {
        assertNull(phraseLengthRefusal(twentyFour))
        assertNull(phraseLengthRefusal("  " + twentyFour.replace(" ", " \n\t ") + "\n"))
    }
}
