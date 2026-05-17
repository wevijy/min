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
    private fun verifiedKey(hash: String) = "contact.$hash.verified"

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

    /**
     * MSGR-VERIFY: подтверждена ли идентичность контакта out-of-band
     * (сверка safety-number / личный QR-скан). Флаг привязан к
     * **dest-hash**, не к имени: ротация identity = другой dest-hash =
     * заново `false` (нельзя унаследовать доверие на сменённый ключ).
     * Независим от lifecycle имени — dest-hash криптографически коммитит
     * pubkey, удаление UI-метки крипто-факт не меняет.
     */
    fun isVerified(hash: String): Boolean = prefs.getString(verifiedKey(hash)) == "1"

    /** Пометить/снять verified для dest-hash. Хранится sealed (SEC-1c). */
    fun setVerified(hash: String, verified: Boolean) {
        if (verified) {
            prefs.putString(verifiedKey(hash), "1")
        } else {
            prefs.remove(verifiedKey(hash))
        }
    }
}
