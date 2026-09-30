// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * `RECOVERY-PASSWORD-KDF-ON-MAIN-THREAD` — memory-hard KDF не зовётся с
 * UI-потока.
 *
 * Экран настроек восстановления делал это синхронно прямо в `onClick`:
 * `TextButton(onClick = { onConfirm(pw) })` → `persist` → `IdentityDek.load`
 * (Keystore GCM) → `recoveryWrapDek` → Argon2id `m=19456 KiB, t=2, p=1`
 * (`crates/min-crypto/src/recovery.rs`), ни одной корутины. Различитель был
 * измерен и назван в самой строке: **зеркальный** путь проверки того же
 * пароля (`RecoveryGateScreen`) уже делал это в `Dispatchers.IO`, то есть
 * правильная форма проекту известна и не применена в одном сайте из двух.
 *
 * Правило перечисляющее и покрывает весь класс «тяжёлый FFI на UI-потоке», а
 * не один починенный сайт: рядом с KDF в тот же список входят экспорт и
 * применение backup'а — они читают и пишут файлы аккаунта целиком.
 *
 * Чего тест НЕ утверждает: величину задержки на телефоне. Она `UNCONFIRMED` —
 * снимается только замером на устройстве. Здесь проверяется структурный факт
 * «вызов лексически внутри `withContext(Dispatchers.IO/Default)`», и его
 * достаточно, чтобы вызов не шёл в главном диспетчере.
 */
class BlockingKdfPolicyTest {

    /** Тяжёлые FFI-вызовы: Argon2id и полный проход по файлам аккаунта. */
    private val heavyCalls = listOf(
        "recoveryWrapDek",
        "recoveryUnwrapDek",
        "backupExport",
        "backupImportParse",
        "backupImportApply",
        // TASK-190: PIN PBKDF2 (100k iterations), picked-file reads and the
        // image/avatar re-encode are the same class — seconds on the UI thread.
        "setPin",
        "verifyPin",
        "openInputStream",
        "recompress",
        "encodeAvatar",
    )

    private val offMainThread = Regex("""withContext\s*\(\s*Dispatchers\.(?:IO|Default)\s*\)""")

    /** Диапазоны тел `withContext(Dispatchers.IO/Default) { … }` в файле. */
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
     * Совпадение — это `fun name(`, объявление, а не вызов: непосредственно
     * перед именем (через пробелы/переносы) стоит ключевое слово `fun`.
     * Различитель нужен, потому что facade-обёртки (`NodeRepository`) названы
     * так же, как оборачиваемый FFI-вызов — без него собственное объявление
     * обёртки неотличимо текстом от вызова и остаётся вне любого
     * `withContext`-блока по построению, даже когда тело обёртки его честно
     * содержит.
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
                // `\(` отсекает строки импорта: там имя стоит без скобки.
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
        // Счётчик рассмотренного: ноль вызовов или ноль блоков значил бы
        // «шаблон не знает формы», и тогда «нарушений нет» ничего не стоит.
        val found = sites()
        val blocks = MainSourceTree.files().sumOf { offMainBlocks(MainSourceTree.masked(it.readText())).size }
        assertTrue("не найдено ни одного тяжёлого вызова — шаблон устарел", found.isNotEmpty())
        assertTrue("не разобрано ни одного withContext-блока — шаблон устарел", blocks > 0)
        assertEquals(
            "каждое имя из списка обязано где-то вызываться, иначе список протух",
            heavyCalls.toSet(),
            found.map { it.call }.toSet(),
        )
    }

    @Test
    fun every_heavy_ffi_call_runs_off_the_main_dispatcher() {
        val found = sites()
        val offenders = found.filterNot { it.offMain }.map { "${it.where} (${it.call})" }
        assertEquals(
            "тяжёлый FFI вне withContext(Dispatchers.IO/Default) — это UI-поток " +
                "(рассмотрено вызовов: ${found.size}): $offenders",
            emptyList<String>(),
            offenders,
        )
    }

    @Test
    fun both_sides_of_the_recovery_password_are_off_the_main_dispatcher() {
        // Именно асимметрия и была дефектом: проверка пароля уже уходила в IO,
        // установка — нет. Проверяем пару поимённо, чтобы сообщение об отказе
        // называло сторону, а не «где-то в дереве».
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
            assertEquals("$relative: вызовов $call", 1, calls.size)
            checked++
            assertTrue(
                "$relative: $call идёт на UI-потоке — Argon2id m=19456 KiB блокирует кадр",
                blocks.any { calls[0] in it },
            )
        }
        assertEquals("рассмотрено сторон", 2, checked)
    }
}
