// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * ONBOARD-1: `min://intro` — единственная из четырёх схем (`contact`/`intro`/
 * `invite`/`node`), у которой в манифесте теперь есть `<data>`. Решение
 * автора 2026-09-10 (`ONBOARD-1`):
 * тап по визитке-ссылке должен открывать приложение — до этого все четыре
 * схемы были paste-only.
 *
 * Текстовый разбор манифеста, а не Android-парсер XML: манифест — plain-JVM
 * ресурс, поднимать инструментацию ради нескольких строк незачем (тот же
 * довод, что у [NetworkSecurityPolicyTest]).
 */
class AndroidManifestIntroDeepLinkTest {

    private fun moduleRoot(): File {
        // Рабочий каталог Gradle-теста = каталог модуля (`android/app`); не
        // полагаемся на это молча — не найдя дерева, тест обязан краснеть.
        val candidates = listOf(File("src/main"), File("app/src/main"), File("android/app/src/main"))
        val root = candidates.firstOrNull { it.isDirectory }
        assertTrue("не найдено src/main (cwd=${File(".").absolutePath}) — прибор сломан", root != null)
        return root!!
    }

    private fun manifestText(): String {
        val manifest = File(moduleRoot(), "AndroidManifest.xml")
        assertTrue("нет ${manifest.path}", manifest.isFile)
        return manifest.readText()
    }

    @Test
    fun min_intro_has_a_view_intent_filter_with_browsable_and_data() {
        val text = manifestText()
        // Блок MainActivity целиком, а не первое вхождение по файлу.
        val activityStart = text.indexOf("""android:name=".MainActivity"""")
        assertTrue("нет <activity android:name=\".MainActivity\"> в манифесте", activityStart >= 0)
        val activityEnd = text.indexOf("</activity>", activityStart)
        assertTrue("не нашли закрывающий </activity>", activityEnd > activityStart)
        val activityBlock = text.substring(activityStart, activityEnd)

        assertTrue(
            "нет android.intent.action.VIEW в блоке MainActivity",
            activityBlock.contains("""android.intent.action.VIEW"""),
        )
        assertTrue(
            "нет category BROWSABLE в блоке MainActivity",
            activityBlock.contains("""android.intent.category.BROWSABLE"""),
        )
        assertTrue(
            "нет category DEFAULT в блоке MainActivity",
            activityBlock.contains("""android.intent.category.DEFAULT"""),
        )
        assertTrue(
            "нет <data android:scheme=\"min\" android:host=\"intro\" /> в блоке MainActivity",
            Regex("""<data\s+android:scheme="min"\s+android:host="intro"\s*/>""").containsMatchIn(activityBlock),
        )
        // LAUNCHER intent-filter обязан остаться — новый блок добавлен, а не
        // заменил собой запуск приложения.
        assertTrue(
            "пропал LAUNCHER intent-filter",
            activityBlock.contains("""android.intent.category.LAUNCHER"""),
        )
    }

    @Test
    fun only_intro_gained_a_data_element() {
        // ONBOARD-1 — только intro; contact/invite/node вне скоупа (Surgical
        // Changes). `<data` целиком по манифесту должен быть ровно один —
        // тот, что у intro. Ноль здесь означало бы "правку не увидели", не
        // "схем нет" — манифест уже читается тестом выше.
        val text = manifestText()
        val dataElements = MainSourceTree.countOf(text, "<data")
        assertEquals(
            "в манифесте должен остаться ровно один <data> (min://intro); " +
                "contact/invite/node вне скоупа этого diff'а",
            1,
            dataElements,
        )
    }
}
