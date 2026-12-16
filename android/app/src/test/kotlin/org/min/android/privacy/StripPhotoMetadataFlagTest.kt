// SPDX-License-Identifier: Apache-2.0
package org.min.android.privacy

import android.app.Application
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MainSourceTree
import org.min.android.MinApp
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * TASK-810 (decided 2026-12-16): the Privacy switch "Remove metadata from
 * photos" is gone — the choice is made on each send of a photo as "File".
 * Its value is not kept: an update drops it under both names it had
 * (`remove_file_location` before TASK-750, `strip_photo_metadata` since).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class StripPhotoMetadataFlagTest {

    private val app = ApplicationProvider.getApplicationContext<Application>()

    /** A prefs file as an update finds it: [old] under the old key, [new] under the new one. */
    private fun migrated(old: Boolean?, new: Boolean?): Pair<Boolean?, Boolean> {
        val prefs = app.getSharedPreferences("t750-${old}-${new}", Context.MODE_PRIVATE)
        prefs.edit().apply {
            old?.let { putBoolean(MinApp.KEY_REMOVE_FILE_LOCATION_OLD, it) }
            new?.let { putBoolean(MinApp.KEY_STRIP_PHOTO_METADATA, it) }
        }.commit()
        MinApp.migrateRenamedKeys(prefs)
        val value = if (prefs.contains(MinApp.KEY_STRIP_PHOTO_METADATA)) prefs.getBoolean(MinApp.KEY_STRIP_PHOTO_METADATA, false) else null
        return value to prefs.contains(MinApp.KEY_REMOVE_FILE_LOCATION_OLD)
    }

    /**
     * The name is TASK-750's (its AC names this test, and `check-tasks`
     * holds it); what it checks is TASK-810's: the value no longer survives,
     * neither under the old key nor under the new one. To be renamed
     * `the_retired_photo_switch_is_not_kept` together with TASK-750's AC.
     */
    @Test
    fun the_old_flag_value_survives_the_rename() {
        assertEquals(
            "(value under the new key, old key left): old on, old off, both set, new only, nothing set",
            List(5) { null to false },
            listOf(migrated(true, null), migrated(false, null), migrated(true, true), migrated(null, true), migrated(null, null)),
        )
        // The real path: every read of the app's prefs goes through the migration first.
        val minApp = MainSourceTree.file("MinApp.kt").readText()
        assertTrue(
            "MinApp's prefs run the migration before anything reads them",
            Regex("""val prefs: SharedPreferences by lazy \{[^}]*getSharedPreferences\(PREFS, Context\.MODE_PRIVATE\)\.also\(::migrateRenamedKeys\)""")
                .containsMatchIn(minApp),
        )
    }
}
