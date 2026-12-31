// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import android.content.res.Configuration
import android.content.res.Resources
import java.util.Locale
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.navigation.settingsRoute
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * TASK-726 (decided 2026-12-17): search in Settings finds every row of the
 * registry by the title it shows, in both languages, and opens its page; a
 * row people call by another word is found by it and says so; the six
 * explanation cards are not searched; a query typed in the other keyboard
 * layout is read in the right one. The rows are read from the app's own
 * string resources, so a renamed row is searched by its new name.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class SettingsSearchTest {

    private val cards = setOf(
        Setting.NOTIFICATIONS_OFF_CARD,
        Setting.PHRASE_CHECK_CARD,
        Setting.BACKUP_CARD,
        Setting.STORAGE_SUMMARY,
        Setting.BACKUP_NOTE,
        Setting.VPN_HINT,
    )

    private fun res(language: String): Resources {
        val app = RuntimeEnvironment.getApplication()
        val config = Configuration(app.resources.configuration).apply { setLocale(Locale.forLanguageTag(language)) }
        return app.createConfigurationContext(config).resources
    }

    private fun find(query: String, language: String): SettingsSearchResult =
        searchSettings(query, searchEntries(res(language)), Locale.forLanguageTag(language))

    @Test
    fun every_setting_found_by_its_title() {
        assertEquals("only the six cards are left out", cards, Setting.entries.filter { it.search() == null }.toSet())
        var checked = 0
        for (language in LANGUAGES) {
            val entries = searchEntries(res(language))
            assertEquals(language, Setting.entries.size - cards.size, entries.size)
            for (entry in entries) {
                val hits = searchSettings(entry.title, entries, Locale.forLanguageTag(language)).hits
                assertTrue(
                    "$language: «${entry.title}» finds ${entry.setting} by its title",
                    hits.any { it.entry.setting == entry.setting && it.synonym == null && it.matchStart >= 0 },
                )
                assertNotNull("${entry.setting} opens a page", settingsRoute(entry.setting.opens()))
                checked++
            }
        }
        // Execution proof: every searchable row was searched in both languages.
        assertEquals(LANGUAGES.size * (Setting.entries.size - cards.size), checked)
    }

    @Test
    fun synonym_finds_its_setting() {
        val cases = listOf(
            Triple("ru", "бэкап", Setting.BACKUP_ENTRY),
            Triple("ru", "пароль", Setting.APP_LOCK),
            Triple("ru", "темн", Setting.THEME), // "dark", with the dots over the letter or not
            Triple("ru", "шрифт", Setting.TEXT_SIZE),
            Triple("en", "dark", Setting.THEME),
            Triple("en", "fingerprint", Setting.APP_LOCK),
            // TASK-834: the retired "Show read receipts" row's title finds the one read setting.
            Triple("ru", "Показывать прочитано", Setting.READ_RECEIPTS),
            Triple("en", "Show read receipts", Setting.READ_RECEIPTS),
        )
        for ((language, query, setting) in cases) {
            val hit = find(query, language).hits.firstOrNull { it.entry.setting == setting }
            assertNotNull("$language «$query» finds $setting", hit)
            assertNotNull("$language «$query»: found by a synonym, and says which", hit!!.synonym)
            assertTrue("$language «$query»: ${hit.synonym}", normalize(hit.synonym!!).contains(normalize(query)))
        }
        // The control: a title hit is not captioned with a synonym.
        assertNull(find("Тема", "ru").hits.first { it.entry.setting == Setting.THEME }.synonym)
        for (language in LANGUAGES) {
            val entries = searchEntries(res(language))
            assertTrue("$language: no card is searched", entries.none { it.setting in cards })
        }
    }

    @Test
    fun wrong_layout_query_is_retried() {
        val retried = find("ntvf", "ru")
        assertEquals("тема", retried.retriedAs)
        assertEquals(Setting.THEME, retried.hits.first().entry.setting)
        // The other way round, for an English phone.
        val back = find("еруьу", "en")
        assertEquals("theme", back.retriedAs)
        assertEquals(Setting.THEME, back.hits.first().entry.setting)
        // The control: a query that finds something as typed is not retried.
        val plain = find("тема", "ru")
        assertNull(plain.retriedAs)
        assertEquals(Setting.THEME, plain.hits.first().entry.setting)
    }

    private companion object {
        val LANGUAGES = listOf("en", "ru")
    }
}
