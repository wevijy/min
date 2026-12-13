// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-723 (decision 2026-12-13): Min draws its icons with its own set,
 * `MinIcons` (`ui/components/MinIcons.kt`, `ImageVector` paths). The Material
 * icon artifact `androidx.compose.material:material-icons-core` is gone from
 * the build; these rules keep it from coming back unnoticed — one import, and
 * the next person would re-add the dependency to make it compile.
 *
 * Instrument: the main-module source text ([MainSourceTree]), comments and
 * strings masked. Each rule prints what it examined next to its verdict, and
 * a live control of another shape (`MinIcons.` use sites) proves the scan
 * reads real code: a zero without it would read as "nothing found".
 */
class NoMaterialIconsTest {

    private val materialIcons = Regex("""\bandroidx\.compose\.material\.icons\b""")
    private val minIconsUse = Regex("""\bMinIcons\.""")

    @Test
    fun the_scan_sees_both_shapes() {
        // The pattern fires on an import and on a fully qualified use alike.
        assertEquals(1, materialIcons.findAll("import androidx.compose.material.icons.filled.Add").count())
        assertEquals(1, materialIcons.findAll("x = androidx.compose.material.icons.Icons.Filled.Add").count())
        // ...and not on Material 3, which stays.
        assertEquals(0, materialIcons.findAll("import androidx.compose.material3.Icon").count())
    }

    @Test
    fun no_material_icons_in_app() {
        val files = MainSourceTree.files()
        var minIconsSites = 0
        val hits = mutableListOf<String>()
        for (f in files) {
            val masked = MainSourceTree.masked(f.readText())
            minIconsSites += minIconsUse.findAll(masked).count()
            materialIcons.findAll(masked).forEach { m ->
                hits += "${MainSourceTree.relative(f)}:${MainSourceTree.lineAt(masked, m.range.first)}"
            }
        }
        println("no_material_icons_in_app: examined ${files.size} files, MinIcons. sites $minIconsSites, material icons ${hits.size}")
        assertTrue("examined ${files.size} files — the probe found no sources", files.size > 100)
        assertTrue("no MinIcons. use found — the scan does not read real code", minIconsSites > 0)
        assertEquals("Material icons are back (use MinIcons): $hits", emptyList<String>(), hits)
    }

    @Test
    fun no_material_icons_dependency() {
        val candidates = listOf(File("build.gradle.kts"), File("app/build.gradle.kts"), File("android/app/build.gradle.kts"))
        val build = candidates.firstOrNull { it.isFile && it.readText().contains("org.min.android") }
        assertTrue("app build.gradle.kts not found (cwd=${File(".").absolutePath}) — the probe is broken", build != null)
        val text = build!!.readText()
        assertTrue(
            "the build file has no Material 3 dependency — the probe reads the wrong file",
            text.contains("androidx.compose.material3:material3"),
        )
        val lines = text.lines().withIndex()
            .filter { (_, l) -> !l.trimStart().startsWith("//") && l.contains("androidx.compose.material:material-icons") }
            .map { (i, l) -> "${i + 1}: ${l.trim()}" }
        assertEquals("material-icons is a dependency again (use MinIcons): $lines", emptyList<String>(), lines)
    }
}
