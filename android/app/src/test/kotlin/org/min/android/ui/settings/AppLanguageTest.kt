// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import android.app.Application
import android.content.Context
import android.view.ContextThemeWrapper
import androidx.test.core.app.ApplicationProvider
import java.io.File
import java.util.Locale
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MainSourceTree
import org.min.android.R
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * TASK-816 (decided 2026-12-16): Min's language is chosen inside Min, applies
 * at once and survives a restart.
 */
@RunWith(RobolectricTestRunner::class)
class AppLanguageTest {

    private val app: Application get() = ApplicationProvider.getApplicationContext()

    /** A new activity's resources, as `MainActivity.attachBaseContext` builds them. */
    private fun freshActivityContext(): Context {
        val base = ContextThemeWrapper(app, R.style.Theme_Min)
        AppLanguage.overrideFor(app)?.let(base::applyOverrideConfiguration)
        return base
    }

    /**
     * AC #1, below Android 13: the choice is stored, and an activity created
     * afterwards — after a restart, with nothing in memory — speaks it.
     * Choosing the phone's language again lays nothing over.
     */
    @Test
    @Config(sdk = [30], application = Application::class)
    fun chosen_language_persists_across_restart() {
        assertNull("nothing chosen yet", AppLanguage.chosen(app))
        assertEquals("Language", freshActivityContext().getString(R.string.iface_language))

        AppLanguage.choose(app, "ru")
        assertEquals("ru", AppLanguage.chosen(app))
        assertEquals("Язык", freshActivityContext().getString(R.string.iface_language))

        AppLanguage.choose(app, null)
        assertNull(AppLanguage.chosen(app))
        assertNull(AppLanguage.overrideFor(app))
        assertEquals("Language", freshActivityContext().getString(R.string.iface_language))
    }

    /** Android 13+: the system's per-app store holds the choice, and Min lays nothing over it. */
    @Test
    @Config(sdk = [35], application = Application::class)
    fun from_android_13_the_system_keeps_the_choice() {
        AppLanguage.choose(app, "ru")
        assertEquals("ru", AppLanguage.chosen(app))
        assertNull("the system applies it, not Min", AppLanguage.overrideFor(app))
        AppLanguage.choose(app, null)
        assertNull(AppLanguage.chosen(app))
    }

    @Test
    fun options_name_each_language_in_itself_and_in_english() {
        val options = languageOptions("As on the phone", Locale.forLanguageTag("de"), listOf("en", "ru"))
        assertEquals(
            listOf(
                LanguageOption(null, "As on the phone", "Deutsch"),
                LanguageOption("en", "English", "English"),
                LanguageOption("ru", "Русский", "Russian"),
            ),
            options,
        )
        assertEquals(0, selectedLanguage(options, null))
        assertEquals(2, selectedLanguage(options, "ru"))
        assertEquals("a region still finds its language", 2, selectedLanguage(options, "ru-RU"))
        assertEquals("a language Min does not ship falls back to the phone", 0, selectedLanguage(options, "fr"))
    }

    /** The picker offers exactly the languages the APK carries: `values` is English, plus each `values-xx`. */
    @Test
    fun shipped_languages_match_the_resource_folders() {
        val res = File(MainSourceTree.root(), "../../../../res").canonicalFile
        assertTrue("no res folder at $res", res.isDirectory)
        val qualified = res.listFiles().orEmpty()
            .filter { it.isDirectory && File(it, "strings.xml").isFile }
            .map { it.name }
        assertTrue("the base strings are read", "values" in qualified)
        val languages = qualified.mapNotNull { name ->
            when {
                name == "values" -> "en"
                // A language qualifier: two or three letters, optionally a -rXX region.
                Regex("""values-([a-z]{2,3})(-r[A-Z]{2})?""").matches(name) -> name.removePrefix("values-").substringBefore("-r")
                else -> null
            }
        }.sorted()
        println("AppLanguageTest: string folders $qualified")
        assertEquals(languages, AppLanguage.SHIPPED.sorted())
    }
}
