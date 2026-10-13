// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * A class property declared after an `init` block is not yet initialised
 * while that block runs: Kotlin runs initialisers and `init` blocks in
 * declaration order. `NodeViewModel` had four such properties; its `init`
 * called `restorePendingCreateNames()`, which writes `pendingCreateNames`,
 * declared 260 lines below — a null deque at construction time.
 *
 * Rule: no class property follows an `init` block of the same class.
 */
class InitOrderPolicyTest {

    private val property = Regex(
        """^(\s+)(?:@\S+\s+)*(?:(?:private|internal|public|protected|override|lateinit|open|final)\s+)*(?:val|var)\s""",
    )

    /** `line: text` of every property declared after an `init` block, plus the count of `init` blocks seen. */
    private fun lateProperties(masked: String): Pair<List<String>, Int> {
        val lines = masked.split('\n')
        val late = mutableListOf<String>()
        var inits = 0
        for ((i, line) in lines.withIndex()) {
            val init = Regex("""^(\s+)init \{""").find(line) ?: continue
            inits++
            val indent = init.groupValues[1].length
            for (j in i + 1 until lines.size) {
                val next = lines[j]
                if (next.isBlank()) continue
                val depth = next.length - next.trimStart().length
                if (depth < indent) break
                val match = property.find(next)
                if (depth == indent && match != null && match.groupValues[1].length == indent) {
                    late += "${j + 1}: ${next.trim()}"
                }
            }
        }
        return late to inits
    }

    @Test
    fun the_parser_sees_a_property_after_init() {
        val sample = """
            class Sample {
                private val early = 1
                init {
                    use()
                }
                private var late = 2
            }
        """.trimIndent()
        val (late, inits) = lateProperties(sample)
        assertEquals(1, inits)
        assertEquals(listOf("6: private var late = 2"), late)
    }

    @Test
    fun no_class_property_is_declared_after_an_init_block() {
        val files = MainSourceTree.files()
        var inits = 0
        var independent = 0
        val violations = mutableListOf<String>()
        for (file in files) {
            val masked = MainSourceTree.masked(file.readText())
            val (late, seen) = lateProperties(masked)
            inits += seen
            independent += MainSourceTree.countOf(masked, "init {")
            late.forEach { violations += "${MainSourceTree.relative(file)}:$it" }
        }
        assertTrue("no source files — the probe is broken", files.isNotEmpty())
        assertEquals("init blocks the parser saw vs an independent count", independent, inits)
        assertEquals(
            "properties after init in ${files.size} files, $inits init blocks:\n" + violations.joinToString("\n"),
            emptyList<String>(),
            violations,
        )
    }
}
