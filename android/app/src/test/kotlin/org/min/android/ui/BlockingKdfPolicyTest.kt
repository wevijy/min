// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * `RECOVERY-PASSWORD-KDF-ON-MAIN-THREAD` — the memory-hard KDF is not called from the
 * UI thread.
 *
 * The recovery settings screen did this synchronously right in `onClick`:
 * `TextButton(onClick = { onConfirm(pw) })` → `persist` → `IdentityDek.load`
 * (Keystore GCM) → `recoveryWrapDek` → Argon2id `m=19456 KiB, t=2, p=1`
 * (`crates/min-crypto/src/recovery.rs`), not a single coroutine. The discriminator was
 * measured and named in the line itself: the **mirror** path of checking the same
 * password (`RecoveryGateScreen`) already did this on `Dispatchers.IO`, i.e.
 * the right shape is known to the project and was not applied at one site out of two.
 *
 * The rule is enumerating and covers the whole class "a heavy FFI call on the UI thread", and
 * not one fixed site: next to the KDF the list also includes exporting and
 * applying a backup — they read and write the account files as a whole.
 *
 * What the test does NOT assert: the amount of delay on a phone. It is `UNCONFIRMED` —
 * it is only measured by a run on a device. Here the structural fact is checked:
 * "the call is lexically inside `withContext(Dispatchers.IO/Default)`", and it is
 * enough to keep the call off the main dispatcher.
 */
class BlockingKdfPolicyTest {

    /** Heavy FFI calls: Argon2id and a full pass over the account files. */
    private val heavyCalls = listOf(
        "recoveryWrapDek",
        "recoveryUnwrapDek",
        "backupExportFd",
        "backupReadHead",
        "backupImportParse",
        "backupImportApplyFd",
        // TASK-190: PIN PBKDF2 (100k iterations), picked-file reads and the
        // image/avatar re-encode are the same class — seconds on the UI thread.
        "setPin",
        "verifyPin",
        "openInputStream",
        "recompress",
        // TASK-402: the picker no longer calls `encodeAvatar` (its only caller in
        // main); the crop screen decodes, turns, cuts and encodes the picked photo.
        "decodeForCrop",
        "cutSquare",
        "encodeAvatarSquare",
        "encodeFullPhoto",
        // TASK-713: cutting the location copies the picked photo, up to 32 MiB.
        "strip",
    )

    private val offMainThread = Regex("""withContext\s*\(\s*Dispatchers\.(?:IO|Default)\s*\)""")

    /** Ranges of the `withContext(Dispatchers.IO/Default) { … }` bodies in the file. */
    private fun offMainBlocks(mask: String): List<IntRange> {
        val blocks = mutableListOf<IntRange>()
        for (m in offMainThread.findAll(mask)) {
            var i = m.range.last + 1
            while (i < mask.length && mask[i].isWhitespace()) i++
            if (i >= mask.length || mask[i] != '{') continue
            val close = MainSourceTree.matching(mask, i)
            if (close > 0) blocks += i..close
        }
        return blocks
    }

    private data class Site(val where: String, val call: String, val offMain: Boolean)

    /**
     * A match is `fun name(`, a declaration rather than a call: immediately
     * before the name (across spaces/newlines) stands the keyword `fun`.
     * The discriminator is needed because facade wrappers (`NodeRepository`) are named
     * the same as the FFI call they wrap — without it the wrapper's own declaration is
     * textually indistinguishable from a call and stays outside any
     * `withContext` block by construction, even when its body honestly
     * contains one.
     */
    private fun isDeclaration(mask: String, matchStart: Int): Boolean {
        var i = matchStart - 1
        while (i >= 0 && mask[i].isWhitespace()) i--
        val wordEnd = i + 1
        while (i >= 0 && (mask[i].isLetterOrDigit() || mask[i] == '_')) i--
        val wordStart = i + 1
        return wordStart < wordEnd && mask.substring(wordStart, wordEnd) == "fun"
    }

    private fun sites(): List<Site> {
        val found = mutableListOf<Site>()
        for (file in MainSourceTree.files()) {
            val text = file.readText()
            val mask = MainSourceTree.masked(text)
            val blocks = offMainBlocks(mask)
            for (call in heavyCalls) {
                // `\(` filters out import lines: there the name has no parenthesis.
                for (m in Regex("""\b$call\s*\(""").findAll(mask)) {
                    val at = m.range.first
                    if (isDeclaration(mask, at)) continue
                    found += Site(
                        where = "${MainSourceTree.relative(file)}:${MainSourceTree.lineAt(text, at)}",
                        call = call,
                        offMain = blocks.any { at in it },
                    )
                }
            }
        }
        return found
    }

    @Test
    fun the_scanner_finds_both_the_calls_and_the_dispatcher_blocks() {
        // The counter of what was examined: zero calls or zero blocks would mean
        // "the template does not know the shape", and then "no violations" is worth nothing.
        val found = sites()
        val blocks = MainSourceTree.files().sumOf { offMainBlocks(MainSourceTree.masked(it.readText())).size }
        assertTrue("no heavy call found: the pattern is outdated", found.isNotEmpty())
        assertTrue("no withContext block parsed: the pattern is outdated", blocks > 0)
        assertEquals(
            "every name in the list must be called somewhere, otherwise the list is stale",
            heavyCalls.toSet(),
            found.map { it.call }.toSet(),
        )
    }

    @Test
    fun every_heavy_ffi_call_runs_off_the_main_dispatcher() {
        val found = sites()
        val offenders = found.filterNot { it.offMain }.map { "${it.where} (${it.call})" }
        assertEquals(
            "heavy FFI outside withContext(Dispatchers.IO/Default) runs on the UI thread " +
                "(calls examined: ${found.size}): $offenders",
            emptyList<String>(),
            offenders,
        )
    }

    @Test
    fun both_sides_of_the_recovery_password_are_off_the_main_dispatcher() {
        // It is exactly the asymmetry that was the defect: the password check already went to IO,
        // the setup did not. We check the pair by name, so that the failure message
        // names the side, not "somewhere in the tree".
        val pair = mapOf(
            "ui/recovery/RecoverySettingsScreen.kt" to "recoveryWrapDek",
            "ui/recovery/RecoveryGateScreen.kt" to "recoveryUnwrapDek",
        )
        var checked = 0
        for ((relative, call) in pair) {
            val file: File = MainSourceTree.file(relative)
            val mask = MainSourceTree.masked(file.readText())
            val blocks = offMainBlocks(mask)
            val calls = Regex("""\b$call\s*\(""").findAll(mask).map { it.range.first }.toList()
            assertEquals("$relative: calls of $call", 1, calls.size)
            checked++
            assertTrue(
                "$relative: $call runs on the UI thread — Argon2id m=19456 KiB blocks the frame",
                blocks.any { calls[0] in it },
            )
        }
        assertEquals("sides examined", 2, checked)
    }
}
