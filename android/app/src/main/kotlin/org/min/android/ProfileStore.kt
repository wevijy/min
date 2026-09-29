// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.min.android.ui.components.AvatarColor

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
 * Фото хранится **байтами** (WebP, base64 в sealed-prefs). Прежняя схема —
 * строка content-URI — измерена и опровергнута единицей 16: URI из
 * photo-picker'а выдаётся с ВРЕМЕННЫМ грантом, и после перезапуска
 * приложения чтение падает (`SecurityException: does not have permission to
 * access picker uri`), а фото молча превращается обратно в инициал. Те же
 * байты уезжают пиру (`min:avatar`), поэтому источник у фото один.
 */
class ProfileStore(private val prefs: ContactPrefs) {

    private fun statusKey(id: String) = "profile.$id.status"
    private fun hueKey(id: String) = "profile.$id.hue"
    private fun colorKey(id: String) = "profile.$id.color"
    /// Ключ прежней (опровергнутой) схемы — остался ради очистки в [clear].
    private fun avatarUriKey(id: String) = "profile.$id.avatar_uri"
    private fun avatarPhotoKey(id: String) = "profile.$id.avatar_webp"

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

    /**
     * Free avatar colour picked on the wheel, or `null` for auto (the
     * name-derived gradient, tinted by [avatarHueOverride] when set). A
     * garbled or out-of-range value reads as auto.
     */
    fun avatarColor(id: String): AvatarColor? {
        val parts = prefs.getString(colorKey(id))?.split(',') ?: return null
        val nums = parts.mapNotNull { it.toIntOrNull() }
        if (nums.size != 3 || parts.size != 3) return null
        return AvatarColor(nums[0], nums[1], nums[2]).takeIf { it.isValid() }
    }

    /** Set or clear the free avatar colour. `null` or out of range clears it (= auto). */
    fun setAvatarColor(id: String, color: AvatarColor?) {
        if (color != null && color.isValid()) {
            prefs.putString(colorKey(id), "${color.h},${color.s},${color.l}")
        } else {
            prefs.remove(colorKey(id))
        }
    }

    private fun AvatarColor.isValid() = h in 0..359 && s in 0..100 && l in 0..100

    /**
     * Фото профиля байтами (WebP ≤ потолка провода) либо `null`. Битая
     * base64-строка читается как «фото нет» — экран не роняем.
     */
    fun avatarPhoto(id: String): ByteArray? {
        val raw = prefs.getString(avatarPhotoKey(id)) ?: return null
        return runCatching { java.util.Base64.getDecoder().decode(raw) }.getOrNull()
    }

    /** Задать/очистить фото профиля. `null`/пустой массив — удалить запись. */
    fun setAvatarPhoto(id: String, bytes: ByteArray?) {
        if (bytes == null || bytes.isEmpty()) {
            prefs.remove(avatarPhotoKey(id))
        } else {
            prefs.putString(avatarPhotoKey(id), java.util.Base64.getEncoder().encodeToString(bytes))
        }
    }

    /** Стереть весь профиль активной identity (статус, акцент, фото). */
    fun clear(id: String) {
        prefs.remove(statusKey(id))
        prefs.remove(hueKey(id))
        prefs.remove(colorKey(id))
        prefs.remove(avatarUriKey(id))
        prefs.remove(avatarPhotoKey(id))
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
        avatarColor(oldId)?.let { setAvatarColor(newId, it) }
        avatarPhoto(oldId)?.let { setAvatarPhoto(newId, it) }
        clear(oldId)
    }
}
