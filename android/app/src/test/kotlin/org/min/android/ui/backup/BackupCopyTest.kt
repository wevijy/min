// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.backup

import java.io.File
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-569: the backup screen names the three secrets of one story and gives
 * no advice that only holds in some state — "set a recovery password" stood
 * there while one was set.
 */
class BackupCopyTest {

    private val stringTag = Regex("""<string name="([^"]+)"[^>]*>(.*?)</string>""", RegexOption.DOT_MATCHES_ALL)

    private fun strings(locale: String): Map<String, String> {
        val root = listOf(File("src/main/res"), File("app/src/main/res"), File("android/app/src/main/res"))
            .first { it.isDirectory }
        return stringTag.findAll(File(root, "$locale/strings.xml").readText())
            .associate { it.groupValues[1] to it.groupValues[2] }
    }

    @Test
    fun the_backup_footer_holds_in_every_state() {
        val cases = mapOf(
            "values-ru" to Triple("фраза восстановления", "пароль аккаунта", listOf("задайте", "совет", "пароль восстановления")),
            "values" to Triple("recovery phrase", "account password", listOf("tip", "set a", "recovery password")),
        )
        for ((locale, case) in cases) {
            val (phrase, password, stale) = case
            val footer = strings(locale).getValue("backup_footer").lowercase()
            assertTrue("$locale: the phrase is named", phrase in footer)
            assertTrue("$locale: the account password is named", password in footer)
            for (word in stale) assertFalse("$locale: «$word» in the footer", word in footer)
        }
    }
}
