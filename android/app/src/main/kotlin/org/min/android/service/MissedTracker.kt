// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

/**
 * MSGR-NOTIFY: счётчик пропущенных сообщений (пришедших пока app в
 * фоне, UI не виден), сгруппированный **по отправителю** (N3). Чистая
 * логика → plain-JVM unit-тест.
 *
 * **Honest boundary (advisor):** на эмуляторе нет реального mesh-peer →
 * нет настоящих `LxmfReceived`-событий, поэтому Android-постинг
 * нотификации on-device напрямую не воспроизвести. Верифицируем здесь
 * детерминированную счётную логику (record/​reset/total/bySender);
 * Service — тонкая Android-оболочка над ней (канал создаётся, codepath
 * не падает — проверяется отдельно `dumpsys`/no-crash).
 *
 * Семантика «при reconnect» из спеки реализована как **missed-while-
 * backgrounded** (developer-решение; counter-argument против буквального
 * «при reconnect»):
 * shipped-архитектура FGS-always-online ⇒ строгий offline→online редок и
 * пропускал бы доминирующий кейс; LXMF без node-side store-and-forward ⇒
 * сообщения не приходят burst'ом. Сброс — при возврате в foreground.
 *
 * N3-решение (advisor): данные = только счётчики per-sender ⇒ нотиф
 * рендерится `InboxStyle` (строка на отправителя), НЕ `MessagingStyle`
 * (та требует тел сообщений → scope-взрыв + немедленная
 * lock-redaction-проблема; «MessagingStyle» в исходной задаче —
 * казуальный лейбл N1-автора, не контракт).
 *
 * `@Synchronized`: `record()` зовётся из event-loop (Dispatchers.IO),
 * `reset()`/`bySender()` — из binder-коллектора / построителя нотифа
 * (другие корутины) → конкурентно. `bySender()` отдаёт **копию-снимок**
 * (insertion-order), чтобы конкурентный `record()` во время построения
 * нотификации не корраптил отрисовку.
 */
class MissedTracker {

    private val perSender = LinkedHashMap<String, Int>()

    /** Зарегистрировать пропущенное сообщение от отправителя. */
    @Synchronized
    fun record(senderHash: String) {
        perSender[senderHash] = (perSender[senderHash] ?: 0) + 1
    }

    /** Сброс при возврате в foreground (нотификация своё отслужила). */
    @Synchronized
    fun reset() {
        perSender.clear()
    }

    /** Всего пропущено (сумма по отправителям) — для summary «N». */
    @Synchronized
    fun total(): Int = perSender.values.sum()

    /** Снимок «отправитель → счётчик» в порядке первого появления. */
    @Synchronized
    fun bySender(): Map<String, Int> = LinkedHashMap(perSender)
}
