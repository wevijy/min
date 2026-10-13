// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-213 (AUDIT-3, LOW): `IdentityDek.store` wrote the wrapped DEK with
 * `apply()`, an asynchronous disk write. On first install `getOrCreate`
 * stores a fresh DEK and returns it, and the node then writes identity
 * files sealed under it. A kill before the queued write reaches disk
 * leaves identity files without a DEK blob and without the logout flag:
 * the next boot hits the brick guard in `getOrCreate` and refuses to start,
 * and the identity can no longer be decrypted.
 *
 * The rule: `store` writes synchronously (`commit()`) and does not ignore
 * a failed write. Source-text instrument ([MainSourceTree]) because the
 * real path needs the Android Keystore.
 */
class IdentityDekDurabilityTest {

    private fun storeBody(): String {
        val mask = MainSourceTree.masked(MainSourceTree.file("security/IdentityDek.kt").readText())
        val head = Regex("""fun\s+store\s*\(\s*context\s*:\s*Context\s*,\s*dek\s*:\s*ByteArray\s*\)""").find(mask)
        assertTrue("IdentityDek.store(context, dek) not found — instrument looks at the wrong shape", head != null)
        val open = mask.indexOf('{', head!!.range.last)
        val close = MainSourceTree.matching(mask, open)
        assertTrue("unbalanced body of IdentityDek.store", close > open)
        return mask.substring(open, close + 1)
    }

    @Test
    fun the_wrapped_dek_is_written_synchronously_and_checked() {
        val body = storeBody()
        assertTrue("store writes no prefs at all — instrument looks at the wrong shape", body.contains(".edit()"))
        assertFalse("the DEK blob is written with apply(): a kill can lose it", body.contains(".apply()"))
        assertTrue("the DEK blob is not written with commit()", body.contains(".commit()"))
        assertTrue("the result of commit() is not checked", Regex("""\bcheck\s*\(""").containsMatchIn(body))
    }
}
