// SPDX-License-Identifier: Apache-2.0
package org.min.android

/**
 * MSGR-TYPING, единица 14 («неписалка»): решение о том, уходит ли наружу
 * маркер «печатает» и показываем ли мы чужой.
 *
 * Логика вынесена сюда, а не оставлена внутри `NodeViewModel`, ровно потому,
 * что она и есть предмет тумблера: гейт, который живёт в теле Android-класса,
 * нечем измерить — его пришлось бы проверять глазами на устройстве. Здесь это
 * чистая функция, и обе руки замера (тумблер включён / выключен) считаются в
 * plain-JVM тесте.
 *
 * Тумблер **взаимный**: выключив его, человек и не отправляет свой маркер, и
 * не видит чужой. Односторонний вариант («не шлю, но смотрю») дал бы
 * договор, который читается как обмен, но им не является; кроме того ровно
 * такое обещание уже написано у отметок о прочтении — и там оно
 * НЕ выполняется (дефект `READ-RECEIPTS-OFF-STILL-SHOWS-THEIRS`).
 */

/**
 * Уходит ли маркер «печатает» пиру прямо сейчас.
 *
 * @param enabled тумблер «Показывать, что я печатаю» ([MinApp.sendTypingMarkers])
 * @param nowMs текущее время
 * @param lastSentMs когда маркер этому пиру уходил в прошлый раз (0 = ни разу)
 * @param debounceMs минимальный интервал между маркерами
 */
fun typingMarkerLeaves(
    enabled: Boolean,
    nowMs: Long,
    lastSentMs: Long,
    debounceMs: Long,
): Boolean = enabled && nowMs - lastSentMs >= debounceMs

/**
 * Показывать ли «X печатает…» в шапке чата.
 *
 * @param enabled тот же тумблер: выключен ⇒ индикатор не показываем никому
 * @param peerIsTyping пир прислал маркер и тот ещё не истёк
 * @param peerBlocked пир заблокирован: его сообщения UI отбрасывает
 *   (MSGR-BLOCK), значит и «печатает…» не показываем (TASK-213)
 */
fun peerTypingVisible(enabled: Boolean, peerIsTyping: Boolean, peerBlocked: Boolean): Boolean =
    enabled && peerIsTyping && !peerBlocked
