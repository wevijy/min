// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.licenses

import android.content.Context
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * The Licences screen reads the asset that `scripts/licenses.py` writes. The
 * script's own check guards the inventory; this test guards the other half —
 * that the app can read what the script wrote, through the packaged assets.
 */
@RunWith(RobolectricTestRunner::class)
class LicenseCatalogTest {

    private val ctx: Context = RuntimeEnvironment.getApplication()

    @Test
    fun the_packaged_asset_parses_with_every_kind_present() {
        val entries = LicenseCatalog.load(ctx)
        val kinds = entries.groupingBy { it.kind }.eachCount()
        assertEquals(LicenseKind.entries.toSet(), kinds.keys)
        assertEquals(1, kinds[LicenseKind.APP])
    }

    @Test
    fun every_entry_carries_a_non_blank_text() {
        val entries = LicenseCatalog.load(ctx)
        val bare = entries.filter { e -> e.texts.isEmpty() || e.texts.any { it.body.isBlank() } }
        assertTrue("entries without text: ${bare.map { it.name }}", bare.isEmpty())
    }

    @Test
    fun vendored_c_the_crate_metadata_cannot_see_is_listed() {
        val native = LicenseCatalog.load(ctx).filter { it.kind == LicenseKind.NATIVE }.map { it.name }
        assertTrue("native entries: $native", native.containsAll(listOf("libzstd", "SQLCipher", "OpenSSL")))
    }

    @Test
    fun a_shared_text_resolves_for_every_entry_that_names_it() {
        val json = """
            {"entries": [
              {"kind": "rust", "name": "a", "version": "1", "license": "MIT",
               "source": "s", "texts": [{"file": "LICENSE", "id": "t"}]},
              {"kind": "maven", "name": "b", "version": "2", "license": "MIT",
               "source": "s", "note": "n", "texts": [{"file": "LICENSE", "id": "t"}]}
            ], "texts": {"t": "body"}}
        """.trimIndent()
        val entries = LicenseCatalog.parse(json)
        assertEquals(listOf("body", "body"), entries.map { it.texts.single().body })
        assertEquals(listOf(null, "n"), entries.map { it.note })
    }
}
