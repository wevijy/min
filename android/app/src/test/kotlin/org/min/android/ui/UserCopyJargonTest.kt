// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-556: the words people read are the words they use. The vocabulary
 * settled on 2026-11-02 replaced engineering terms ("security
 * verification", "a single packet", "Wi-Fi interface"), bracketed role
 * letters and shouting capitals; this keeps them from coming back, in both
 * languages. TASK-926 (decided 2026-12-29) settled one name for each thing: a
 * node, a contact card, a contact; the names they replaced are here too.
 */
class UserCopyJargonTest {

    /** Locale directory → phrases the approved vocabulary retired. */
    private val retired = mapOf(
        "values" to listOf(
            "Security verification", "end-to-end encryption is confirmed", "key has been substituted",
            "connection out of sync", "keys verified", "single packet", "Wi-Fi interface",
            "dangerous file", "ALL your", "any device, forever", "our commitments", "[O]", "[A]", "[S]",
            "node busy", "Channels and groups", "internet node", "mail node", "my mail", "Tap to exchange",
            "Identity verified",
        ),
        "values-ru" to listOf(
            "Сверка безопасности", "шифрование подтверждено", "подмены ключа", "связь сбилась",
            "ключи проверены", "одним пакетом", "Wi-Fi-интерфейс", "опасный файл", "ВСЕМ",
            "устройстве, навсегда", "наши обязательства", "[В]", "[А]", "[П]", "узел занят", "Каналы и группы",
            "интернет-узел", "почтов", "мою почту", "по касанию", "собеседник", "Собеседник", "дентичность",
        ),
    )

    private val stringTag = Regex("""<string name="([^"]+)"[^>]*>(.*?)</string>""", RegexOption.DOT_MATCHES_ALL)

    private fun resRoot(): File {
        val root = listOf(File("src/main/res"), File("app/src/main/res"), File("android/app/src/main/res"))
            .firstOrNull { it.isDirectory }
        assertTrue("src/main/res not found (cwd=${File(".").absolutePath})", root != null)
        return root!!
    }

    private fun strings(locale: String): Map<String, String> {
        val xml = File(resRoot(), "$locale/strings.xml")
        assertTrue("missing ${xml.path}", xml.isFile)
        return stringTag.findAll(xml.readText()).associate { it.groupValues[1] to it.groupValues[2] }
    }

    @Test
    fun userStringsAvoidJargon() {
        val offenders = mutableListOf<String>()
        for ((locale, phrases) in retired) {
            val values = strings(locale)
            // Live control: the parse read the file, not an empty map.
            assertTrue("$locale: only ${values.size} strings parsed", values.size >= MIN_STRINGS)
            for ((name, text) in values) {
                phrases.filter { it in text }.forEach { offenders += "$locale/$name: «$it»" }
            }
        }
        assertEquals("retired jargon in user strings", emptyList<String>(), offenders)
    }

    /**
     * TASK-941: the name is not broadcast, it lies in the card a person gives
     * out, so the first screen must not say that whoever is nearby reads it.
     */
    @Test
    fun onboarding_name_hint_does_not_promise_nearby() {
        for ((locale, nearby) in mapOf("values" to "nearby", "values-ru" to "рядом")) {
            val values = strings(locale)
            // Live control: the word is found where it belongs.
            assertTrue("$locale: control", nearby in values.getValue("nearby_presence_near"))
            for (name in listOf("onb_name_hint", "onb_name_required")) {
                val text = values.getValue(name)
                assertTrue("$locale/$name: «$text»", nearby !in text)
            }
        }
    }

    private companion object {
        /** Each locale holds well over this many strings; fewer means the parse broke. */
        const val MIN_STRINGS = 500
    }
}
