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
 * TASK-750 (decided 2026-12-14): the photo metadata switch is named for what
 * it does, `stripPhotoMetadata`; its value under the old key
 * `remove_file_location` is kept through the update.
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

    @Test
    fun the_old_flag_value_survives_the_rename() {
        assertEquals(
            "(value under the new key, old key left): on, off, a new value already set, nothing set",
            listOf(true to false, false to false, false to false, null to false),
            listOf(migrated(true, null), migrated(false, null), migrated(true, false), migrated(null, null)),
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
