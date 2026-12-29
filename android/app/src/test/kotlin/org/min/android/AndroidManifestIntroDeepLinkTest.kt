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
        assertTrue("src/main not found (cwd=${File(".").absolutePath}) — the probe is broken", root != null)
        return root!!
    }

    private fun manifestText(): String {
        val manifest = File(moduleRoot(), "AndroidManifest.xml")
        assertTrue("missing ${manifest.path}", manifest.isFile)
        return manifest.readText()
    }

    @Test
    fun min_intro_has_a_view_intent_filter_with_browsable_and_data() {
        val text = manifestText()
        // The whole MainActivity block, not the first occurrence in the file.
        val activityStart = text.indexOf("""android:name=".MainActivity"""")
        assertTrue("no <activity android:name=\".MainActivity\"> in the manifest", activityStart >= 0)
        val activityEnd = text.indexOf("</activity>", activityStart)
        assertTrue("closing </activity> not found", activityEnd > activityStart)
        val activityBlock = text.substring(activityStart, activityEnd)

        assertTrue(
            "no android.intent.action.VIEW in the MainActivity block",
            activityBlock.contains("""android.intent.action.VIEW"""),
        )
        assertTrue(
            "no category BROWSABLE in the MainActivity block",
            activityBlock.contains("""android.intent.category.BROWSABLE"""),
        )
        assertTrue(
            "no category DEFAULT in the MainActivity block",
            activityBlock.contains("""android.intent.category.DEFAULT"""),
        )
        assertTrue(
            "no <data android:scheme=\"min\" android:host=\"intro\" /> in the MainActivity block",
            Regex("""<data\s+android:scheme="min"\s+android:host="intro"\s*/>""").containsMatchIn(activityBlock),
        )
        // The LAUNCHER intent filter must remain — the new block was added, and did not
        // replace the app launch.
        assertTrue(
            "LAUNCHER intent-filter is gone",
            activityBlock.contains("""android.intent.category.LAUNCHER"""),
        )
    }

    /**
     * A link tapped while Min runs must reach the running activity
     * (`onNewIntent`), not start a second one. Two instances share one
     * service binder: the first, stopping, cleared it under the second, and
     * every send failed with "Service is connecting" (emulator round
     * 2026-11-15, two `MainActivity` records in one task).
     */
    @Test
    fun a_link_opens_the_running_activity_not_a_second_one() {
        val text = manifestText()
        val activityStart = text.indexOf("""android:name=".MainActivity"""")
        assertTrue("no <activity android:name=\".MainActivity\"> in the manifest", activityStart >= 0)
        val tagEnd = text.indexOf(">", activityStart)
        assertTrue("the MainActivity tag is not closed", tagEnd > activityStart)
        assertTrue(
            "MainActivity must be singleTask: a second instance takes the service binder away",
            text.substring(activityStart, tagEnd).contains("""android:launchMode="singleTask""""),
        )
    }

    @Test
    fun only_intro_and_node_links_open_min() {
        // ONBOARD-1 — intro; TASK-718 — node. contact / invite stay paste-only.
        // Zero here would mean "the edit was not seen", not "there are no
        // schemes" — the manifest is already read by the test above.
        val schemes = Regex("android:scheme=\"([^\"]*)\"").findAll(manifestText()).map { it.groupValues[1] }.toList()
        assertEquals(
            "exactly two links open Min (min://intro, min://node); contact/invite are paste-only",
            2,
            schemes.count { it == "min" },
        )
        // TASK-928: besides them only a card's file, handed over by another app.
        assertEquals(setOf("min", "content"), schemes.toSet())
    }
}
