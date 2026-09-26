// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `CLEARTEXT-PERMITTED-APP-WIDE` — сторож пары «политика ⇄ отсутствие
 * потребителей».
 *
 * `cleartextTrafficPermitted` читают только cleartext-aware клиенты
 * (HttpURLConnection / OkHttp / Cronet / WebView / MediaPlayer по http-URL);
 * сырых сокетов транспорта он не касается. Поэтому одного утверждения
 * «в конфиге `false`» мало: политика осмысленна ровно до тех пор, пока в
 * приложении нет такого клиента, который в один день попросит вернуть `true`
 * «чтобы заработало». Обе половины проверяются вместе — у стража их две, и
 * они бывают из разных мест: страж одной половины поломку другой не видит.
 */
class NetworkSecurityPolicyTest {

    private fun moduleRoot(): File {
        // Рабочий каталог Gradle-теста = каталог модуля (`android/app`); не
        // полагаемся на это молча — не найдя дерева, тест обязан краснеть.
        val candidates = listOf(File("src/main"), File("app/src/main"), File("android/app/src/main"))
        val root = candidates.firstOrNull { it.isDirectory }
        assertTrue("не найдено src/main (cwd=${File(".").absolutePath}) — прибор сломан", root != null)
        return root!!
    }

    @Test
    fun cleartext_is_denied_app_wide() {
        val xml = File(moduleRoot(), "res/xml/network_security_config.xml")
        assertTrue("нет ${xml.path}", xml.isFile)
        val text = xml.readText()
        // Комментарий разбирать нечем и незачем: смотрим только атрибуты.
        val attrs = Regex("""cleartextTrafficPermitted\s*=\s*"(\w+)"""")
            .findAll(text.replace(Regex("""<!--.*?-->""", RegexOption.DOT_MATCHES_ALL), ""))
            .map { it.groupValues[1] }
            .toList()
        assertEquals("ожидается ровно одно объявление политики, найдено $attrs", 1, attrs.size)
        assertEquals("cleartext снова разрешён приложению целиком", "false", attrs[0])
    }

    @Test
    fun the_manifest_still_points_at_that_config() {
        // Конфиг, на который не ссылается манифест, не действует вовсе.
        val manifest = File(moduleRoot(), "AndroidManifest.xml")
        assertTrue("нет ${manifest.path}", manifest.isFile)
        val text = manifest.readText()
        assertTrue(
            "манифест не ссылается на @xml/network_security_config",
            text.contains("""android:networkSecurityConfig="@xml/network_security_config""""),
        )
        assertTrue(
            "android:usesCleartextTraffic=\"true\" в манифесте — вторая, конфликтующая политика",
            !text.contains("""android:usesCleartextTraffic="true""""),
        )
    }

    @Test
    fun no_cleartext_aware_http_client_exists_to_be_broken_by_it() {
        // Перечисление, а не выборка: если клиент появится, вернуть `true`
        // окажется дешевле, чем разобраться, — и строка откроется заново.
        val suspects = mapOf(
            "HttpURLConnection" to Regex("""\bHttpURLConnection\b"""),
            "okhttp" to Regex("""okhttp3?\b""", RegexOption.IGNORE_CASE),
            "retrofit" to Regex("""retrofit2?\b""", RegexOption.IGNORE_CASE),
            "WebView" to Regex("""\bWebView\b"""),
            "Cronet" to Regex("""\bCronet"""),
            "ktor" to Regex("""io\.ktor\b"""),
            "URL.openConnection" to Regex("""\.openConnection\("""),
            "URL(" to Regex("""(?<![\w.])URL\("""),
        )
        val roots = listOf(moduleRoot(), File(moduleRoot().parentFile, "androidTest"))
            .filter { it.isDirectory }
        var scanned = 0
        val hits = mutableListOf<String>()
        for (root in roots) {
            for (file in root.walkTopDown()) {
                if (!file.isFile || file.extension !in setOf("kt", "java")) continue
                scanned++
                val text = file.readText()
                for ((name, re) in suspects) {
                    re.find(text)?.let { m ->
                        val line = text.substring(0, m.range.first).count { it == '\n' } + 1
                        hits += "$name @ ${file.path}:$line"
                    }
                }
            }
        }
        // Счётчик рассмотренного: ноль совпадений при нуле просмотренных
        // файлов — это «прибор не туда смотрит», а не «клиентов нет».
        assertTrue("просмотрено файлов: $scanned — дерево не найдено", scanned > 50)
        assertEquals(
            "появился cleartext-aware клиент: пересмотри network_security_config.xml, " +
                "а не возвращай cleartextTrafficPermitted=true. Просмотрено файлов: $scanned",
            emptyList<String>(),
            hits,
        )
    }
}
