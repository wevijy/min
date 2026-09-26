// SPDX-License-Identifier: Apache-2.0
package org.min.android

/**
 * Единица 11 цикла `min-v1-e2e`: закреплённые чаты — device-local набор
 * ключей ленты, которые держатся вверху списка независимо от времени
 * последней активности.
 *
 * Ключ — `FeedItem.stableKey` (`"d:<dest_hash>"` | `"g:<group_id>"` |
 * `"c:<roster_id>"`), поэтому закрепить можно и 1:1-чат, и группу, и канал
 * ОДНИМ механизмом: лента на главном экране единая, а отдельного хранилища
 * у каналов вообще нет ([ContactStore] знает только dest-hash, [GroupStore]
 * — только group-id).
 *
 * **Схема БД не нужна и не заводится.** Закрепление — та же порода метки,
 * что alias/mute/block/ttl ([ContactStore]): живёт на одном устройстве,
 * в сеть не уходит (собеседник не узнаёт, что его закрепили), рестарт
 * переживает через те же sealed prefs.
 *
 * Хранится ОДНИМ csv-значением под ключом [KEY], а не флагом на чат:
 * [SealingContactPrefs] запечатывает значения, но НЕ имена ключей, и
 * раскладка `pin.<hash>` выложила бы список важных чатов прямо в
 * `min_prefs.xml`. Оговорка честная: `contact.<hash>.*` и так перечисляет
 * известные хеши — csv не делает адресную книгу тайной, он лишь не
 * добавляет НОВОГО перечня «а эти для меня важны».
 *
 * Порядок в csv не значим (это множество): внутри закреплённого блока
 * лента всё равно сортируется по активности — см. `orderedForFeed`.
 */
class ChatPinStore(private val prefs: ContactPrefs) {

    /** Закреплённые ключи. Пусто, если не закреплено ничего. */
    fun pinned(): Set<String> =
        prefs.getString(KEY)
            ?.split(SEP)
            ?.filter { it.isNotBlank() }
            ?.toSet()
            .orEmpty()

    fun isPinned(stableKey: String): Boolean = stableKey in pinned()

    /**
     * Закрепить/открепить. Идемпотентно. Пустое множество удаляет ключ
     * (а не пишет пустую строку) — тогда `min_prefs.xml` не хранит даже
     * факта «пользователь трогал закрепление».
     */
    fun setPinned(stableKey: String, pinned: Boolean) {
        // Разделитель безопасен: ключи ленты — префикс + hex-идентификатор,
        // запятой в них не бывает по построению (`FeedItem.directKey` и др.).
        val next = if (pinned) pinned() + stableKey else pinned() - stableKey
        if (next.isEmpty()) {
            prefs.remove(KEY)
        } else {
            prefs.putString(KEY, next.joinToString(SEP))
        }
    }

    private companion object {
        const val KEY = "chats.pinned"
        const val SEP = ","
    }
}
