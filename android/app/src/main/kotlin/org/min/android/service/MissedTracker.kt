package org.min.android.service

/**
 * MSGR-NOTIFY: счётчик «пропущено N» — сообщений, пришедших пока app в
 * фоне (UI не виден). Чистая логика → plain-JVM unit-тест.
 *
 * **Honest boundary (advisor):** на эмуляторе нет реального mesh-peer →
 * нет настоящих `LxmfReceived`-событий, поэтому Android-постинг
 * нотификации on-device напрямую не воспроизвести. Верифицируем здесь
 * детерминированную счётную логику (record/​reset/total); Service —
 * тонкая Android-оболочка над ней (канал создаётся, codepath не падает —
 * проверяется отдельно `dumpsys`/no-crash).
 *
 * Семантика «при reconnect» из спеки реализована как **missed-while-
 * backgrounded** (counter-argument в `IMPROVEMENTS` §6 [MSGR-NOTIFY]):
 * shipped-архитектура FGS-always-online ⇒ строгий offline→online редок и
 * пропускал бы доминирующий кейс; LXMF без node-side store-and-forward ⇒
 * сообщения не приходят burst'ом. Сброс — при возврате в foreground.
 *
 * `@Synchronized`: `record()` зовётся из event-loop (Dispatchers.IO),
 * `reset()` — из binder-коллектора (другая корутина) → конкурентно.
 */
class MissedTracker {

    private var n = 0

    /** Зарегистрировать пропущенное сообщение; вернуть новый total. */
    @Synchronized
    fun record(): Int = ++n

    /** Сброс при возврате в foreground (нотификация своё отслужила). */
    @Synchronized
    fun reset() {
        n = 0
    }

    @Synchronized
    fun total(): Int = n
}
