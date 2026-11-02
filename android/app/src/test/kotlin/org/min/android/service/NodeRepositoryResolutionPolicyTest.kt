// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-566: `app.nodeRepository` builds the node on its first read — the
 * Keystore DEK and a synchronous FFI constructor. Read into a local before
 * `launchFfi` / `launch(Dispatchers.IO)`, it ran on the caller's thread, the
 * main one: a chat open or a keystroke could build the node there. The
 * actions read it lazily (`by lazy`), so the first read happens in the job.
 *
 * Lexical: an eager `val x = app.nodeRepository` in `service/` is a finding
 * unless it is listed below with the reason it runs off the main thread.
 */
class NodeRepositoryResolutionPolicyTest {

    /** Eager reads that are known to run off the main thread, after the node exists. */
    private val allowed = mapOf(
        "FileActions.kt::repo" to 2, // in `suspend fun playable`/`fileItem`, after `info()` read the node
        "MessageActions.kt::api" to 1, // inside `withContext(Dispatchers.IO)` of `addNote`
    )

    private val eager = Regex("""\bval\s+(\w+)\s*=\s*app\.nodeRepository\s*$""", RegexOption.MULTILINE)
    private val lazyRead = Regex("""\bval\s+\w+\s+by\s+lazy\s*\{\s*app\.nodeRepository\s*}""")

    @Test
    fun nodeRepositoryResolvedInsideFfiJob() {
        val files = MainSourceTree.files().filter { MainSourceTree.relative(it).startsWith("service/") }
        assertTrue("no service sources: the probe looks in the wrong place", files.isNotEmpty())
        val found = mutableMapOf<String, Int>()
        var lazies = 0
        for (file in files) {
            val text = MainSourceTree.masked(file.readText())
            eager.findAll(text).forEach { m ->
                val key = "${file.name}::${m.groupValues[1]}"
                found[key] = (found[key] ?: 0) + 1
            }
            lazies += lazyRead.findAll(text).count()
        }
        // Live control: the deferred form is what the actions use, so a
        // pattern that misses it would read every file as clean.
        assertTrue("the deferred reads are not seen: the probe is blind ($lazies)", lazies > 0)
        assertEquals(
            "an eager app.nodeRepository runs on the caller's thread; read it inside the job (examined ${files.size} files)",
            allowed,
            found,
        )
    }
}
