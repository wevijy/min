package org.min.android

/**
 * MSGR-PROFILE: персистентный **локальный** профиль пользователя — статус-
 * текст, выбранный акцент аватара (hue-override) и локально выбранное фото
 * (content-URI). Все значения device-local UI-метки (как alias в
 * [ContactStore]) — НЕ сетевой артефакт; выкладка профиля пирам по wire —
 * отдельная отложенная фича (LXMF profile exchange).
 *
 * Backing — тот же [ContactPrefs]-шов, что у [ContactStore], обёрнутый
 * [SealingContactPrefs] (SEC-1c, Keystore AES-256-GCM) на call-site. Ключи
 * привязаны к **активной identity** (namespace "profile.<id>.*") — у каждой
 * identity свой профиль. При переименовании профиль переносится на новое
 * имя ([migrate], вызывается из `IdentityViewModel.renameProfile`).
 *
 * Фото хранится как строка content-URI (байты НЕ копируются) — рендер-слой
 * сам загружает её при наличии image-loader (см. [org.min.android.ui.components.Avatar]).
 */
class ProfileStore(private val prefs: ContactPrefs) {

    private fun statusKey(id: String) = "profile.$id.status"
    private fun hueKey(id: String) = "profile.$id.hue"
    private fun avatarUriKey(id: String) = "profile.$id.avatar_uri"

    /** Статус-текст профиля, либо `null` если не задан. */
    fun statusText(id: String): String? = prefs.getString(statusKey(id))

    /** Задать/очистить статус. blank/`null` (после trim) — удалить запись. */
    fun setStatusText(id: String, text: String?) {
        val trimmed = text?.trim()
        if (trimmed.isNullOrEmpty()) {
            prefs.remove(statusKey(id))
        } else {
            prefs.putString(statusKey(id), trimmed)
        }
    }

    /**
     * Выбранный акцент аватара (hue 0..359), либо `null` = авто (цвет
     * деривится из имени, см. [org.min.android.ui.components.Avatar]). Битое
     * значение → `null` (guard, без исключения).
     */
    fun avatarHueOverride(id: String): Int? =
        prefs.getString(hueKey(id))?.toIntOrNull()?.takeIf { it in 0..359 }

    /** Задать/очистить hue-override. `null` или вне 0..359 — удалить (= авто). */
    fun setAvatarHueOverride(id: String, hue: Int?) {
        if (hue != null && hue in 0..359) {
            prefs.putString(hueKey(id), hue.toString())
        } else {
            prefs.remove(hueKey(id))
        }
    }

    /** Локально выбранное фото профиля как content-URI, либо `null`. */
    fun avatarImageUri(id: String): String? = prefs.getString(avatarUriKey(id))

    /** Задать/очистить URI фото. blank/`null` — удалить запись. */
    fun setAvatarImageUri(id: String, uri: String?) {
        val trimmed = uri?.trim()
        if (trimmed.isNullOrEmpty()) {
            prefs.remove(avatarUriKey(id))
        } else {
            prefs.putString(avatarUriKey(id), trimmed)
        }
    }

    /** Стереть весь профиль активной identity (статус, акцент, фото). */
    fun clear(id: String) {
        prefs.remove(statusKey(id))
        prefs.remove(hueKey(id))
        prefs.remove(avatarUriKey(id))
    }

    /**
     * MSGR-PROFILE: перенести профиль (статус/акцент/фото) со старого имени
     * на новое после `identity_rename`. Ключи привязаны к имени, поэтому без
     * миграции профиль «пропадает» при переименовании. Копирует только
     * заданные поля, затем стирает старые. No-op при [oldId] == [newId].
     */
    fun migrate(oldId: String, newId: String) {
        if (oldId == newId) return
        statusText(oldId)?.let { setStatusText(newId, it) }
        avatarHueOverride(oldId)?.let { setAvatarHueOverride(newId, it) }
        avatarImageUri(oldId)?.let { setAvatarImageUri(newId, it) }
        clear(oldId)
    }
}
