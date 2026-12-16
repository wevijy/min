// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import android.app.Activity
import android.app.LocaleManager
import android.content.Context
import android.content.ContextWrapper
import android.content.res.Configuration
import android.os.Build
import android.os.LocaleList
import androidx.annotation.RequiresApi
import androidx.core.content.edit
import java.util.Locale

/**
 * TASK-816 (decided 2026-12-16): Min's language, chosen inside Min.
 *
 * Android 13+ keeps a per-app language itself ([LocaleManager]): the choice
 * survives a restart, the system recreates the activity in the new language,
 * and the system's own per-app screen shows the same value. Below 13 there is
 * no such store, so the choice is kept in [PREFS] and laid over the
 * activity's configuration as it is created ([overrideFor], called from
 * `MainActivity.attachBaseContext`); choosing recreates the activity. This is
 * what AppCompat's `setApplicationLocales` does, without the dependency.
 * Below 13 only the activity follows: a notification built from the service
 * keeps the phone's language.
 *
 * A `null` tag is "as on the phone".
 */
object AppLanguage {
    /**
     * The languages the app ships, as BCP 47 tags: `values` (English) and
     * every `values-xx` with a `strings.xml`. `AppLanguageTest` holds this
     * list to the resource folders.
     */
    val SHIPPED: List<String> = listOf("en", "ru")

    private const val PREFS = "app_language"
    private const val KEY_TAG = "tag"

    /** The chosen language's tag, or `null` when Min follows the phone. */
    fun chosen(context: Context): String? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            chosenPerApp(context)
        } else {
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_TAG, null)
        }

    /**
     * Makes [tag] Min's language (`null` — the phone's). On Android 13+ the
     * system applies it and recreates the activity; below, it is stored and
     * the activity behind [context] is recreated to take it.
     */
    fun choose(context: Context, tag: String?) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            choosePerApp(context, tag)
        } else {
            // `apply` updates the in-memory map at once, so the recreated
            // activity below already reads the new value.
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit {
                if (tag == null) remove(KEY_TAG) else putString(KEY_TAG, tag)
            }
            context.findActivity()?.recreate()
        }
    }

    /**
     * Below Android 13: the configuration to lay over a new activity for the
     * stored choice (`applyOverrideConfiguration`); `null` when there is
     * nothing to lay — the phone's language, or Android 13+, where the system
     * does it.
     */
    fun overrideFor(context: Context): Configuration? {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) return null
        val tag = chosen(context) ?: return null
        return Configuration().apply { setLocales(LocaleList(Locale.forLanguageTag(tag))) }
    }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    private fun chosenPerApp(context: Context): String? {
        val locales = context.getSystemService(LocaleManager::class.java)?.applicationLocales
        return if (locales == null || locales.isEmpty) null else locales[0].toLanguageTag()
    }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    private fun choosePerApp(context: Context, tag: String?) {
        context.getSystemService(LocaleManager::class.java)?.applicationLocales =
            if (tag == null) LocaleList.getEmptyLocaleList() else LocaleList.forLanguageTags(tag)
    }

    private tailrec fun Context.findActivity(): Activity? = when (this) {
        is Activity -> this
        is ContextWrapper -> baseContext.findActivity()
        else -> null
    }
}

/** One line of the language picker: the name in the language itself, and in English under it. */
data class LanguageOption(val tag: String?, val name: String, val english: String)

/**
 * TASK-816: the picker's lines — "as on the phone" ([systemLabel], the
 * phone's language [system] under it), then each of [shipped] named in
 * itself with its English name under it, as Telegram lists them.
 */
fun languageOptions(systemLabel: String, system: Locale, shipped: List<String> = AppLanguage.SHIPPED): List<LanguageOption> =
    listOf(LanguageOption(null, systemLabel, selfName(system))) +
        shipped.map { tag ->
            val locale = Locale.forLanguageTag(tag)
            LanguageOption(tag, selfName(locale), locale.getDisplayName(Locale.ENGLISH))
        }

/** Which of [options] is [chosen]: the matching language, or "as on the phone" (0). */
fun selectedLanguage(options: List<LanguageOption>, chosen: String?): Int {
    if (chosen == null) return 0
    val language = Locale.forLanguageTag(chosen).language
    return options.indexOfFirst { it.tag != null && Locale.forLanguageTag(it.tag).language == language }
        .takeIf { it >= 0 } ?: 0
}

private fun selfName(locale: Locale): String =
    locale.getDisplayLanguage(locale).replaceFirstChar { it.titlecase(locale) }
