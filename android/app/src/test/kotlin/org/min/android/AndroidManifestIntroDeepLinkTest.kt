// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * ONBOARD-1: `min://intro` — the only one of the four schemes (`contact` / `intro` /
 * `invite` / `node`) that now has a `<data>` in the manifest. The decision of the
 * decided 2026-09-10 (`ONBOARD-1`):
 * a tap on a contact-card link must open the app — until then all four
 * schemes were paste-only.
 *
 * A text parse of the manifest, not an Android XML parser: the manifest is a plain-JVM
 * resource, and bringing up instrumentation for a few lines is pointless (the same
 * argument as for [NetworkSecurityPolicyTest]).
 */
class AndroidManifestIntroDeepLinkTest {

    private fun moduleRoot(): File {
        // The Gradle test's working directory is the module directory (`android/app`); we do not
        // rely on this silently — if the tree is not found, the test must turn red.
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
        // The whole MainActivity block, not the first occurrence in the file.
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
        // The LAUNCHER intent filter must remain — the new block was added, and did not
        // replace the app launch.
        assertTrue(
            "пропал LAUNCHER intent-filter",
            activityBlock.contains("""android.intent.category.LAUNCHER"""),
        )
    }

    @Test
    fun only_intro_gained_a_data_element() {
        // ONBOARD-1 — only intro; contact / invite / node are out of scope (Surgical
        // Changes). Exactly one `<data` must be in the manifest as a whole —
        // the one of intro. Zero here would mean "the edit was not seen", not
        // "there are no schemes" — the manifest is already read by the test above.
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
