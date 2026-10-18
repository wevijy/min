// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import org.min.android.ui.components.AvatarColor

/**
 * MSGR-PROFILE: the persistent **local** user profile — status
 * text, the chosen avatar accent (hue override) and a locally chosen photo
 * (content URI). All values are device-local UI labels (like the alias in
 * [ContactStore]) — NOT a network artifact; publishing it to peers is
 * a separate deferred feature (LXMF profile exchange).
 *
 * Backing is the same [ContactPrefs] seam as [ContactStore], wrapped in
 * [SealingContactPrefs] (SEC-1c, Keystore AES-256-GCM) at the call site. Keys are
 * bound to the **active identity** (namespace "profile.<id>.*") — each identity has its own
 * profile. On rename the profile is moved to the new name ([migrate], called from
 * `IdentityViewModel.renameProfile`).
 *
 * The photo is stored as **bytes** (WebP, base64 in the sealed prefs). The previous scheme —
 * a content-URI string — was measured and refuted by unit 16: a URI from the
 * photo picker is issued with a TEMPORARY grant, and after an app restart reading
 * fails (`SecurityException: does not have permission to
 * access picker uri`), and the photo silently turns back into the initial. The same
 * bytes go to the peer (`min:avatar`), so the photo has one source.
 */
/**
 * TASK-394: everything that paints the own avatar, read together. A screen that
 * took the photo alone drew the name-derived colour and ignored the pick from
 * Account (field report 2026-10-18, Settings header).
 */
class OwnAvatarLook(val photo: ByteArray?, val hueOverride: Int?, val color: AvatarColor?)

class ProfileStore(private val prefs: ContactPrefs) {

    private fun statusKey(id: String) = "profile.$id.status"
    private fun hueKey(id: String) = "profile.$id.hue"
    private fun colorKey(id: String) = "profile.$id.color"
    private fun avatarPhotoKey(id: String) = "profile.$id.avatar_webp"

    /** The profile status text, or `null` if not set. */
    fun statusText(id: String): String? = prefs.getString(statusKey(id))

    /** Set/clear the status. Blank/`null` (after trim) — remove the entry. */
    fun setStatusText(id: String, text: String?) {
        val trimmed = text?.trim()
        if (trimmed.isNullOrEmpty()) {
            prefs.remove(statusKey(id))
        } else {
            prefs.putString(statusKey(id), trimmed)
        }
    }

    /**
     * The chosen avatar accent (hue 0..359), or `null` = auto (the colour is
     * derived from the name, see [org.min.android.ui.components.Avatar]). A broken
     * value → `null` (a guard, without an exception).
     */
    fun avatarHueOverride(id: String): Int? =
        prefs.getString(hueKey(id))?.toIntOrNull()?.takeIf { it in 0..359 }

    /** Set/clear the hue override. `null` or outside 0..359 — remove (= auto). */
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
     * The profile photo as bytes (WebP ≤ the wire ceiling) or `null`. A broken
     * base64 string is read as "no photo" — the screen is not crashed.
     */
    fun avatarPhoto(id: String): ByteArray? {
        val raw = prefs.getString(avatarPhotoKey(id)) ?: return null
        return runCatching { java.util.Base64.getDecoder().decode(raw) }.getOrNull()
    }

    /** Set/clear the profile photo. `null`/empty array — remove the entry. */
    fun setAvatarPhoto(id: String, bytes: ByteArray?) {
        if (bytes == null || bytes.isEmpty()) {
            prefs.remove(avatarPhotoKey(id))
        } else {
            prefs.putString(avatarPhotoKey(id), java.util.Base64.getEncoder().encodeToString(bytes))
        }
    }

    /** The own avatar of [id] as every screen must draw it: photo, hue override and colour. */
    fun ownAvatar(id: String): OwnAvatarLook = OwnAvatarLook(avatarPhoto(id), avatarHueOverride(id), avatarColor(id))

    /** Wipe the whole profile of the active identity (status, accent, photo). */
    fun clear(id: String) {
        prefs.remove(statusKey(id))
        prefs.remove(hueKey(id))
        prefs.remove(colorKey(id))
        prefs.remove(avatarPhotoKey(id))
    }

    /**
     * MSGR-PROFILE: move the profile (status/accent/photo) from the old name
     * to the new one after `identity_rename`. The keys are bound to the name, so without a
     * migration the profile "disappears" on rename. Copies only the set fields,
     * then erases the old ones. No-op when [oldId] == [newId].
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
