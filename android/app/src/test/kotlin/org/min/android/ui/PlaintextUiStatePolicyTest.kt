// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * `CHAT-DRAFT-AND-SEARCH-IN-SAVED-INSTANCE-STATE` — пользовательский текст не
 * живёт в saveable-состоянии.
 *
 * `rememberSaveable` кладёт значение в `Bundle` активности, то есть отдаёт его
 * за границу процесса: держит `Bundle` система, и переживает он в том числе
 * экран app-lock'а. Неотправленный черновик и поисковые запросы по телам
 * сообщений уезжали туда открытым текстом мимо обоих запечатывающих слоёв
 * (SEC-1c `SealingContactPrefs`, SEC-1 `IdentityDek`). Это граница хранения,
 * а не эксплойт: обхода замка тут нет — гейт композится раньше экрана, а
 * запись `Bundle` на диск остаётся `UNCONFIRMED`, потому что `persistableMode`
 * не задан и `PersistableBundle` не используется. Лечение от этого ответа не
 * зависит.
 *
 * Правило перечисляющее: разбирается ВСЁ saveable-состояние дерева, и каждое
 * имя обязано стоять в списке ниже с причиной. Новая переменная — это решение
 * «содержимое или флаг», и принять его придётся здесь, а не молча.
 *
 * Прибор — исходный текст ([MainSourceTree]): `rememberSaveable` это
 * `@Composable`, в plain-JVM его не исполнить.
 */
class PlaintextUiStatePolicyTest {

    /**
     * Что имеет право уезжать в `Bundle`, и почему. Значения — флаги, индексы
     * и уже публичный материал; содержимого переписки среди них нет.
     */
    private val allowed = mapOf(
        "ui/onboarding/OnboardingScreen.kt::step" to "индекс шага мастера",
        "ui/onboarding/OnboardingScreen.kt::name" to "имя профиля — то же, что уходит announce'ом",
        "ui/onboarding/OnboardingScreen.kt::highSecurity" to "тоггл",
        "ui/chats/ChatListScreen.kt::showNewChat" to "флаг; обязан пережить уход в стороннюю CaptureActivity",
        "ui/chats/ChatListScreen.kt::searchOpen" to "флаг «поиск развёрнут», не запрос",
        "ui/chats/ChatListScreen.kt::folderIdx" to "индекс вкладки-фильтра",
        "ui/chat/ChatScreen.kt::searchOpen" to "флаг «поиск развёрнут», не запрос",
        "ui/identity/IdentityScreen.kt::showQr" to "флаг диалога",
        "ui/identity/IdentityScreen.kt::showEditName" to "флаг диалога",
        "ui/identity/IdentityScreen.kt::draft" to "правка имени профиля — публичный материал",
        "ui/verify/VerifyScreen.kt::verified" to "флаг результата сверки",
        "ui/backup/BackupPhraseCard.kt::showGate" to "флаг диалога",
        "ui/backup/BackupPhraseCard.kt::showDenied" to "флаг диалога",
        "ui/nfc/NfcExchangeScreen.kt::introLinkHandled" to
            "флаг «visitka из min://intro уже импортирована», ONBOARD-1 — " +
                "переживает recreate/rotation, иначе deep-link импортировал бы визитку повторно",
        "navigation/MinNavGraph.kt::tab" to "имя выбранной вкладки",
        "ui/channels/ChannelDiscoveryScreen.kt::showStrangers" to "тоггл «показывать чужие каналы»",
        "ui/licenses/LicensesScreen.kt::openIndex" to "индекс открытой записи в публичном списке лицензий",
    )

    /** Сайты, ради которых строка заведена: содержимое, набранное человеком. */
    private val mustStayOffTheBundle = listOf(
        "ui/chat/ChatScreen.kt" to "draft",
        "ui/chat/ChatScreen.kt" to "searchQuery",
        "ui/chats/ChatListScreen.kt" to "searchQuery",
    )

    private val declaration = Regex("""\b(?:var|val)\s+(\w+)\s+by\s+rememberSaveable\b""")

    private fun saveableNames(): Pair<Set<String>, Int> {
        val found = mutableSetOf<String>()
        var occurrences = 0
        var imports = 0
        for (file in MainSourceTree.files()) {
            val mask = MainSourceTree.masked(file.readText())
            occurrences += MainSourceTree.countOf(mask, "rememberSaveable")
            imports += mask.lineSequence().count {
                it.trimStart().startsWith("import") && it.contains("rememberSaveable")
            }
            for (m in declaration.findAll(mask)) {
                found += "${MainSourceTree.relative(file)}::${m.groupValues[1]}"
            }
        }
        return found to (occurrences - imports)
    }

    @Test
    fun every_saveable_state_in_the_tree_is_a_flag_an_index_or_public_material() {
        val (found, nonImportOccurrences) = saveableNames()

        // Мощность против независимого счёта. Разобранных объявлений обязано
        // быть ровно столько, сколько упоминаний `rememberSaveable` за вычетом
        // импортов; занижение читать как «шаблон не знает формы» (например,
        // появилась форма `val x = rememberSaveable { … }` без `by`), а не как
        // «saveable-состояния стало меньше».
        assertEquals(
            "разобрано объявлений против упоминаний вне импортов — шаблон не знает формы",
            nonImportOccurrences,
            found.size,
        )
        assertTrue("saveable-состояния не видно вовсе — прибор смотрит не туда", found.isNotEmpty())

        val unlisted = (found - allowed.keys).sorted()
        assertEquals(
            "новое saveable-состояние (рассмотрено: ${found.size}). Это содержимое или " +
                "флаг? Содержимое — в `remember`; флаг — впиши сюда с причиной: $unlisted",
            emptyList<String>(),
            unlisted,
        )
        val stale = (allowed.keys - found).sorted()
        assertEquals("список разрешённых разошёлся с деревом: $stale", emptyList<String>(), stale)
    }

    @Test
    fun the_draft_and_both_search_queries_are_plain_remember() {
        // Отсутствие имени в saveable-множестве само по себе значило бы и
        // «переменной больше нет». Поэтому проверяется положительно: она есть
        // и объявлена через `remember`.
        var checked = 0
        val offenders = mutableListOf<String>()
        for ((relative, name) in mustStayOffTheBundle) {
            val mask = MainSourceTree.masked(MainSourceTree.file(relative).readText())
            checked++
            val plain = Regex("""\bvar\s+$name\s+by\s+remember\s*[({]""").containsMatchIn(mask)
            if (!plain) offenders += "$relative::$name"
        }
        assertEquals("рассмотрено сайтов", mustStayOffTheBundle.size, checked)
        assertEquals(
            "пользовательский текст обязан жить в `remember`, а не уезжать в Bundle: $offenders",
            emptyList<String>(),
            offenders,
        )
    }
}
