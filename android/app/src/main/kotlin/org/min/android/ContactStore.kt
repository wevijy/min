package org.min.android

/**
 * Минимальный key-value backing для [ContactStore]. App-реализация —
 * поверх `SharedPreferences`; тест — in-memory. Изоляция ради plain-JVM
 * unit-теста (как [ContactHash]/[ConnStatus]).
 */
interface ContactPrefs {
    fun getString(key: String): String?
    fun putString(key: String, value: String)
    fun remove(key: String)
}

/**
 * Персистентная адресная книга: alias (человеческое имя) по LXMF
 * dest-hash. Имя — **device-local UI-метка** (не сетевой артефакт;
 * advisor) — переживает рестарт, чтобы чаты не показывались hex-
 * заглушкой. Пустое/`null` имя удаляет запись.
 */
class ContactStore(private val prefs: ContactPrefs) {

    private fun key(hash: String) = "contact.$hash"

    /** Сохранённый alias, либо `null` если не задан. */
    fun nameFor(hash: String): String? = prefs.getString(key(hash))

    /** Задать/обновить alias. `null`/blank (после trim) — удалить запись. */
    fun setName(hash: String, name: String?) {
        val trimmed = name?.trim()
        if (trimmed.isNullOrEmpty()) {
            prefs.remove(key(hash))
        } else {
            prefs.putString(key(hash), trimmed)
        }
    }
}
