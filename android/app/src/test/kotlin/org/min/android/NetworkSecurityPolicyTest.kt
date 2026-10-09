// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `CLEARTEXT-PERMITTED-APP-WIDE` — a guard of the pair "policy ⇄ absence
 * of consumers".
 *
 * `cleartextTrafficPermitted` is read only by cleartext-aware clients
 * (HttpURLConnection / OkHttp / Cronet / WebView / MediaPlayer over http URLs);
 * it does not touch the raw sockets of the transport. Therefore a single assertion
 * "`false` in the config" is not enough: the policy makes sense exactly as long as the
 * app has no such client that one day asks to return `true`
 * "so that it works". Both halves are checked together — the guard has two of them, and
 * they can come from different places: a guard of one half does not see a breakage of the other.
 */
class NetworkSecurityPolicyTest {

    private fun moduleRoot(): File {
        // The Gradle test working directory = the module directory (`android/app`); we do not
        // rely on it silently — if the tree is not found, the test must go red.
        val candidates = listOf(File("src/main"), File("app/src/main"), File("android/app/src/main"))
        val root = candidates.firstOrNull { it.isDirectory }
        assertTrue("src/main not found (cwd=${File(".").absolutePath}) — the probe is broken", root != null)
        return root!!
    }

    @Test
    fun cleartext_is_denied_app_wide() {
        val xml = File(moduleRoot(), "res/xml/network_security_config.xml")
        assertTrue("missing ${xml.path}", xml.isFile)
        val text = xml.readText()
        // A comment has nothing to parse and no reason to: we look only at the attributes.
        val attrs = Regex("""cleartextTrafficPermitted\s*=\s*"(\w+)"""")
            .findAll(text.replace(Regex("""<!--.*?-->""", RegexOption.DOT_MATCHES_ALL), ""))
            .map { it.groupValues[1] }
            .toList()
        assertEquals("expected exactly one policy declaration, found $attrs", 1, attrs.size)
        assertEquals("cleartext is allowed for the whole app again", "false", attrs[0])
    }

    @Test
    fun the_manifest_still_points_at_that_config() {
        // A config that the manifest does not reference has no effect at all.
        val manifest = File(moduleRoot(), "AndroidManifest.xml")
        assertTrue("missing ${manifest.path}", manifest.isFile)
        val text = manifest.readText()
        assertTrue(
            "the manifest does not reference @xml/network_security_config",
            text.contains("""android:networkSecurityConfig="@xml/network_security_config""""),
        )
        assertTrue(
            "android:usesCleartextTraffic=\"true\" in the manifest — a second, conflicting policy",
            !text.contains("""android:usesCleartextTraffic="true""""),
        )
    }

    @Test
    fun no_cleartext_aware_http_client_exists_to_be_broken_by_it() {
        // An enumeration, not a sample: if a client appears, returning `true`
        // would be cheaper than figuring it out — and the line is reopened anyway.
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
        // The counter of what was examined: zero matches with zero files viewed
        // means "the instrument is looking in the wrong place", not "there are no clients".
        assertTrue("files examined: $scanned — tree not found", scanned > 50)
        assertEquals(
            "a cleartext-aware client appeared: revisit network_security_config.xml, " +
                "do not restore cleartextTrafficPermitted=true. Files examined: $scanned",
            emptyList<String>(),
            hits,
        )
    }
}
