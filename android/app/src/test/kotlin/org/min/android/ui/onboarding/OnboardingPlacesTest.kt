// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.onboarding

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Test
import org.min.android.MainSourceTree
import org.min.android.service.BleBlocker
import org.min.android.ui.gate.bluetoothGateBlocker
import org.min.android.ui.nearby.bleReason

/**
 * TASK-690 AC#2: the redesign moved every element of the onboarding; none
 * may be lost on the way. [BEFORE] is the table «old element → new place»
 * (§5 of the agreed design page, `target/design-review/onboarding-v1`, with
 * the decisions of 2026-12-12/13: the phrase stays in onboarding).
 * One line per element the onboarding had before, conditional ones
 * included. A kept element must be an [OnboardingElement] of the agreed
 * part, and the file that draws the part must place it ([onboardingTag]);
 * an element that left the onboarding names the file and the text that
 * carry it now.
 */
class OnboardingPlacesTest {

    /** Where an element that left the onboarding lives: [marker] must be in [file]. */
    private class Elsewhere(val file: String, val marker: String)

    /** One element of the old onboarding: where it was, what it was, where it goes. */
    private class Old(
        val where: String,
        val what: String,
        val element: String? = null,
        val part: OnboardingPart? = null,
        val elsewhere: List<Elsewhere> = emptyList(),
    )

    private fun kept(where: String, what: String, element: String, part: OnboardingPart) = Old(where, what, element, part)

    private fun moved(where: String, what: String, vararg to: Elsewhere) = Old(where, what, elsewhere = to.toList())

    private companion object {
        const val NAME = "1 Name (Step0)"
        const val ALL = "Steps 2-4"
        const val PHRASE = "2 Phrase (StepBackup)"
        const val CHECK = "3 Check (PhraseCheck)"
        const val RELAY = "4 You help the network (OnboardingRelayStep)"
        const val SYSTEM = "5 System questions in a row"
        const val CHATS = "6 Empty Chats"
        const val RESTORE = "Restore from a backup"

        const val MAIN_ACTIVITY = "MainActivity.kt"
        const val SCREEN = "ui/onboarding/OnboardingScreen.kt"
    }

    private val BEFORE = listOf(
        kept(NAME, "logo", "LOGO", OnboardingPart.NAME),
        kept(NAME, "«Связь, когда сеть не работает»", "TAGLINE", OnboardingPart.NAME),
        kept(NAME, "pitch (now without «без серверов»)", "PITCH", OnboardingPart.NAME),
        kept(NAME, "field «Ваше имя»", "NAME_FIELD", OnboardingPart.NAME),
        kept(NAME, "hint «Как вас увидят рядом»", "NAME_HINT", OnboardingPart.NAME),
        kept(NAME, "«Введите имя…» after an empty «Начать» (TASK-558)", "NAME_REQUIRED", OnboardingPart.NAME),
        kept(NAME, "«Аккаунт уже создан…» when back (TASK-561)", "NAME_FIXED", OnboardingPart.NAME),
        kept(NAME, "«Начать» / «Далее»", "START", OnboardingPart.NAME),
        kept(NAME, "«Восстановить из резервной копии»", "HAVE_ACCOUNT", OnboardingPart.NAME),
        kept(NAME, "spinner «Создаём ваши ключи…» / «Проверяем копию…»", "BUSY", OnboardingPart.NAME),
        kept(NAME, "«Не удалось создать профиль…»", "CREATE_ERROR", OnboardingPart.NAME),
        kept(NAME, "the restore's outcome note", "RESTORE_NOTE", OnboardingPart.NAME),
        kept(ALL, "«Шаг N из 4»", "STEP_COUNTER", OnboardingPart.CONNECT),
        kept(PHRASE, "«Ваша фраза восстановления»", "PHRASE_TITLE", OnboardingPart.PHRASE),
        kept(PHRASE, "«Это единственный способ…»", "PHRASE_HINT", OnboardingPart.PHRASE),
        kept(PHRASE, "the 24 words (monospace before)", "PHRASE_WORDS", OnboardingPart.PHRASE),
        kept(PHRASE, "«Копировать»", "PHRASE_COPY", OnboardingPart.PHRASE),
        kept(PHRASE, "«Я записал» (now gender-neutral)", "PHRASE_SAVED", OnboardingPart.PHRASE),
        kept(PHRASE, "«Не показывайте фразу…»", "PHRASE_WARNING", OnboardingPart.PHRASE),
        kept(CHECK, "«Проверьте фразу», its hint, the word fields", "CHECK_FIELDS", OnboardingPart.CHECK),
        kept(CHECK, "«Проверить»", "CHECK_OK", OnboardingPart.CHECK),
        kept(CHECK, "«Проверю позже»", "CHECK_LATER", OnboardingPart.CHECK),
        kept(RELAY, "the round relay glyph", "CONNECT_ART", OnboardingPart.CONNECT),
        kept(RELAY, "«Вы помогаете сети»", "CONNECT_BODY", OnboardingPart.CONNECT),
        kept(RELAY, "«Ваш телефон передаёт сообщения соседей дальше…»", "CONNECT_BODY", OnboardingPart.CONNECT),
        kept(RELAY, "«Прочитать пересылаемые сообщения телефон не может»", "CONNECT_BODY", OnboardingPart.CONNECT),
        moved(
            RELAY, "the cost: battery above N %, unmetered only",
            Elsewhere("ui/settings/RelayConditionsRows.kt", "Setting.RELAY_THRESHOLD)"),
            Elsewhere("ui/settings/RelayConditionsRows.kt", "Setting.RELAY_METERED)"),
        ),
        kept(RELAY, "«Ограничить … в Настройках → Сеть»", "CONNECT_LIMITS", OnboardingPart.CONNECT),
        kept(RELAY, "«Понятно»", "CONNECT_GO", OnboardingPart.CONNECT),
        moved(
            SYSTEM, "notifications → nearby devices → turn Bluetooth on",
            Elsewhere(SCREEN, "activity?.askConnectQuestions(then)"),
            Elsewhere(MAIN_ACTIVITY, "fun askConnectQuestions(then: () -> Unit)"),
        ),
        moved(
            SYSTEM, "the battery sheet «Пусть Min работает в фоне» (timing unchanged: end of the first start)",
            Elsewhere(MAIN_ACTIVITY, "askedAtOnboarding -> maybeOfferBatteryExemption()"),
        ),
        kept(CHATS, "«Здесь будут ваши чаты»", "CHATS_EMPTY_STATE", OnboardingPart.CHATS_EMPTY),
        kept(CHATS, "«Добавьте первый контакт…»", "CHATS_EMPTY_STATE", OnboardingPart.CHATS_EMPTY),
        kept(CHATS, "«Добавить контакт» (no second one, decided 2026-12-13)", "CHATS_EMPTY_STATE", OnboardingPart.CHATS_EMPTY),
        moved(
            RESTORE, "straight to Chats, bare system questions",
            Elsewhere(SCREEN, "if (restored) onComplete() else step = OnboardingStep.PHRASE"),
        ),
    )

    /** The files that draw each part; an element of the part must be placed in one of them. */
    private val files = mapOf(
        OnboardingPart.NAME to listOf(SCREEN),
        OnboardingPart.RESTORE to listOf(SCREEN),
        OnboardingPart.CONNECT to listOf(SCREEN, "ui/onboarding/OnboardingRelayStep.kt"),
        OnboardingPart.PHRASE to listOf(SCREEN),
        OnboardingPart.CHECK to listOf(SCREEN),
        OnboardingPart.CHATS_EMPTY to listOf("ui/chats/ChatsLanding.kt"),
    )

    /**
     * Elements that are not a line of the table: what the redesign added.
     * RESTORE_* — TASK-804's explainer before the file manager (decided 2026-12-16);
     * the internet choice of form «Б» left with TASK-804 until TASK-659.
     * NAME_REFUSED — why the core refuses the typed name (TASK-731).
     */
    private val NEW = setOf(
        "CONNECT_TITLE", "CONNECT_PERMISSIONS", "PHRASE_SHOW", "CHATS_NEAR_LINE", "NAME_REFUSED",
        "RESTORE_TITLE", "RESTORE_FACTS", "RESTORE_PICK",
    )

    private fun text(path: String): String = File(MainSourceTree.root(), path).takeIf { it.isFile }?.readText().orEmpty()

    @Test
    fun every_onboarding_element_has_a_place() {
        // Execution proof: the whole table is read, its rows as on the design page's map plus the decisions.
        assertEquals("rows of the table «old element → new place»", 35, BEFORE.size)

        val kept = BEFORE.filter { it.element != null }
        val lost = kept.filter { old -> OnboardingElement.entries.none { it.name == old.element } }
            .map { "${it.where} · ${it.what} → ${it.element}" }
        assertEquals("elements with no place in the new onboarding", emptyList<String>(), lost)

        val misplaced = kept.filter { OnboardingElement.valueOf(it.element!!).part != it.part }
            .map { "${it.where} · ${it.what}: ${OnboardingElement.valueOf(it.element!!).part}, agreed ${it.part}" }
        assertEquals("elements on another screen than agreed", emptyList<String>(), misplaced)

        val gone = BEFORE.filter { it.element == null }
        assertEquals("elements that left the onboarding, each to a named place", 4, gone.size)
        val unfound = gone.flatMap { old -> old.elsewhere.filter { it.marker !in text(it.file) }.map { "${old.what}: ${it.file} «${it.marker}»" } }
        assertEquals("left the onboarding, and not found where they went", emptyList<String>(), unfound)

        val unplaced = OnboardingElement.entries.filter { e ->
            files.getValue(e.part).none { "OnboardingElement.${e.name})" in text(it) }
        }.map { "${it.name} (${it.part})" }
        assertEquals("elements no screen places", emptyList<String>(), unplaced)

        val extra = OnboardingElement.entries.map { it.name }.filter { name -> BEFORE.none { it.element == name } }.toSet()
        assertEquals("control: the registry holds the table's rows and the named new ones", NEW, extra)
    }

    /**
     * The five reasons the BLE radio does not run (`nearby_ble_reason_*`).
     * The plan's landing line named three; after the decisions none of
     * them is a line on Chats, so each must still be said somewhere: all five
     * on the Contacts radio line, the three a person can fix by the
     * Bluetooth gate, and the two screen 2 asks about by its questions.
     */
    @Test
    fun every_ble_reason_has_a_place() {
        assertEquals("reasons", 5, BleBlocker.entries.size)
        val reasons = BleBlocker.entries.map { bleReason(it) }.toSet()
        assertEquals("the Contacts radio line names each reason by its own words", 5, reasons.size)

        val gated = BleBlocker.entries.filter { bluetoothGateBlocker(it) != null }.toSet()
        assertEquals(setOf(BleBlocker.NO_PERMISSION, BleBlocker.ADAPTER_OFF, BleBlocker.LOCATION_OFF), gated)

        val announced = setOf(ConnectAsk.NEARBY_DEVICES, ConnectAsk.LOCATION, ConnectAsk.BLUETOOTH)
        assertEquals("screen 2 announces the grant and the switch", announced, ConnectAsk.entries.toSet() - ConnectAsk.NOTIFICATIONS)
    }
}
