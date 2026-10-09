// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `SEALED-PREFS-DISCIPLINE-UNENFORCED` — an enumerating check "all
 * consumers of [ContactPrefs] are wrapped in [SealingContactPrefs]".
 *
 * Such a check did not exist at all. The only scanning test
 * (`PrefSealerInstrumentedTest`) looks at the isolated `sec1c_itest_prefs`, and
 * not at the production `min_prefs` — "the guard exists" and "the guard watches the right file"
 * are different claims here. A raw
 * access to the same file is normal by design (`MinApp` keeps the onboarding flags
 * and toggles there), so a ban on the file itself cannot be set — what can be checked is exactly
 * that **every** implementation of `ContactPrefs` goes into the
 * app through the sealing decorator.
 *
 * The instrument is the source text, not the runtime: the sites are created in `MinApp`,
 * `MinService`, two ViewModels and on the identity screen, and there is no way to assemble them
 * all in a plain JVM.
 */
class SealedPrefsDisciplineTest {

    private fun mainSources(): List<File> {
        // The Gradle test's working directory is the module directory (`android/app`), but
        // we will not silently rely on that: if the directory is missing, the test must
        // turn red, not "find nothing".
        val candidates = listOf(
            File("src/main/kotlin"),
            File("app/src/main/kotlin"),
            File("android/app/src/main/kotlin"),
        )
        val root = candidates.firstOrNull { it.isDirectory }
        assertTrue(
            "не найден каталог исходников (cwd=${File(".").absolutePath}) — прибор сломан",
            root != null,
        )
        return root!!.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()
    }

    @Test
    fun every_anonymous_contact_prefs_is_wrapped_in_the_sealing_decorator() {
        val anonymous = Regex("""object\s*:\s*ContactPrefs""")
        val files = mainSources()
        assertTrue("исходников не видно вовсе", files.size > 50)

        var sites = 0
        val unwrapped = mutableListOf<String>()
        for (file in files) {
            val text = file.readText()
            for (m in anonymous.findAll(text)) {
                sites++
                // The decorator wraps the site right at the place of creation:
                // `SealingContactPrefs(\n  object : ContactPrefs { ... }, PrefSealer)`.
                val lookBack = text.substring(maxOf(0, m.range.first - 200), m.range.first)
                if (!lookBack.contains("SealingContactPrefs(")) {
                    val line = text.substring(0, m.range.first).count { it == '\n' } + 1
                    unwrapped += "${file.path}:$line"
                }
            }
        }
        // The count of what was examined: zero sites would mean "the template does not know the
        // shape",
        // not "there are no violations".
        assertTrue("не найдено ни одного потребителя ContactPrefs — шаблон устарел", sites > 0)
        assertEquals("сырой потребитель ContactPrefs (значения лягут на диск открытым текстом): $unwrapped", emptyList<String>(), unwrapped)
    }

    @Test
    fun the_only_named_implementation_is_the_decorator_itself() {
        // A named class implementing ContactPrefs would get past the check above
        // by construction: it is not an `object : ContactPrefs`.
        //
        // The implementation must be told apart from the consumer: `class ContactStore(private
        // val prefs: ContactPrefs)` takes the interface as a parameter, it does not inherit
        // it. The mark of an implementation is `ContactPrefs` in the supertype list, that is,
        // after the colon that stands AFTER the constructor parameter list
        // (`) : ContactPrefs`) or right after the name (`object X : ContactPrefs`).
        // The first revision of the template did not tell them apart and declared four
        // consumers to be implementations — an instrument that gives a plausible answer is
        // also subject to checking.
        val implWithCtor = Regex("""(?:class|object)\s+(\w+)\s*(?:<[^>]*>)?\s*\([^)]*\)\s*:\s*([^{\n]*)""")
        val implNoCtor = Regex("""(?:class|object)\s+(\w+)\s*(?:<[^>]*>)?\s*:\s*([^{\n]*)""")
        val found = mutableSetOf<String>()
        var declarations = 0
        for (file in mainSources()) {
            val text = file.readText()
            for (re in listOf(implWithCtor, implNoCtor)) {
                for (m in re.findAll(text)) {
                    declarations++
                    val supertypes = m.groupValues[2]
                    if (Regex("""\bContactPrefs\b""").containsMatchIn(supertypes)) {
                        found += m.groupValues[1]
                    }
                }
            }
        }
        // The count of what was examined: zero declarations would mean "the template does not know
        // the
        // shape", not "there are no implementations".
        assertTrue("не разобрано ни одного объявления — шаблон устарел", declarations > 20)
        assertEquals(
            "новая именованная реализация ContactPrefs (разобрано объявлений: $declarations): " +
                "обёрнута ли она — проверь и внеси сюда",
            setOf("SealingContactPrefs"),
            found,
        )
    }

    /**
     * META-1: the scalars in `MinApp.SEALED_PREF_KEYS` live in the same raw
     * `min_prefs` as the unsealed toggles, so nothing stops a new
     * `prefs.getString(KEY_PROP_NODE, null)` from reading ciphertext or
     * writing the value back in the clear. The raw form takes two arguments
     * (`getString(key, default)`, `putString(key, value)`); the sealing view
     * reads with one and writes through a variable key.
     */
    @Test
    fun sealed_scalar_keys_are_never_touched_raw() {
        val files = mainSources()
        val minApp = files.single { it.name == "MinApp.kt" }.readText()
        val block = minApp.substringAfter("val SEALED_PREF_KEYS = setOf(", "")
            .substringBefore(")")
        val names = Regex("""KEY_\w+""").findAll(block).map { it.value }.toList()
        // Counter of what was considered: an empty list means the parser lost
        // the declaration, not that there is nothing to guard.
        assertEquals("SEALED_PREF_KEYS не разобран: $names", 6, names.size)

        val raw = Regex(
            """\.(?:getString|putString)\(\s*(?:MinApp\.)?(?:${names.joinToString("|")})\s*,""",
        )
        val hits = mutableListOf<String>()
        for (file in files) {
            val text = file.readText()
            for (m in raw.findAll(text)) {
                val line = text.substring(0, m.range.first).count { it == '\n' } + 1
                hits += "${file.path}:$line"
            }
        }
        assertEquals("сырое обращение к запечатанному ключу: $hits", emptyList<String>(), hits)
    }
}
