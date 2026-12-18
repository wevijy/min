// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.min.android.MinApp
import org.min.android.ui.components.AvatarColor
import timber.log.Timber
import org.min.android.media.ImageAttachment

/**
 * MSGR-PROFILE: the persistent **local** user profile — status
 * text, the chosen avatar accent (hue override) and a locally chosen photo
 * (content URI). All values are device-local UI labels (like the alias in
 * [ContactStore]) — NOT a network artifact; publishing it to peers is
 * a separate deferred feature (LXMF profile exchange).
 *
 * Backing is the same [ContactPrefs] seam as [ContactStore], wrapped in
 * [SealingContactPrefs] (SEC-1c, Keystore AES-256-GCM) at the call site. Keys are
 * bound to the **active identity** — each identity has its own profile. On rename the
 * profile is moved to the new name ([migrate], called from `IdentityViewModel.renameProfile`).
 *
 * TASK-773: the key names do not hold the name. The values are sealed, the
 * names are not, so `profile.<name>.*` handed the nickname TASK-755 seals in
 * the account directory to whoever held the app's data. A key is
 * `profile.k/<tag>.<field>`, the tag an HMAC of the name under a random
 * secret of this phone ([MinApp.KEY_PROFILE_TAG_SECRET]), itself sealed: a
 * guessed name cannot be checked against the file without the Keystore.
 * Not the account's id from TASK-755: finding it opens the sealed nicknames,
 * so it needs the DEK, and a restore makes a new one; the tag of a name
 * needs neither and stays the same through a restore of that name. A
 * backup carries the profile under the name ([portable]); an earlier build's
 * keys under the name are moved when the store is made ([moveNamedKeys]).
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
class OwnAvatarLook(
    val photo: ByteArray?,
    val hueOverride: Int?,
    val color: AvatarColor?,
    /** TASK-833: the full photo (256 px), from [ProfilePhotoStore]; `null` without one. */
    val full: ByteArray? = null,
    /** TASK-833: the large photo (up to 1024 px), from [ProfilePhotoStore]; `null` without one. */
    val large: ByteArray? = null,
) {
    /**
     * TASK-833: the version of the photo to draw an avatar [shownPx] pixels
     * wide from — the smallest whose side reaches it, the largest when none
     * does. The micro-avatar (24 px at most) stretched to the 56 dp of
     * Settings read as pixels on a Pixel 6a. Sides come from the headers.
     */
    fun photoFor(shownPx: Int): ByteArray? {
        val sized = listOfNotNull(photo, full, large)
            .mapNotNull { bytes -> ImageAttachment.inboundSize(bytes, Int.MAX_VALUE)?.let { bytes to minOf(it.width, it.height) } }
            .sortedBy { it.second }
        return (sized.firstOrNull { it.second >= shownPx } ?: sized.lastOrNull())?.first
    }
}

class ProfileStore(private val prefs: ContactPrefs) {

    @Volatile
    private var secret: ByteArray? = null

    init {
        moveNamedKeys()
    }

    private fun statusKey(id: String) = key(id, STATUS)
    private fun hueKey(id: String) = key(id, HUE)
    private fun colorKey(id: String) = key(id, COLOR)
    private fun avatarPhotoKey(id: String) = key(id, AVATAR_PHOTO)

    /** The key of [field] of [name]'s profile; `null` while the tag secret does not open. */
    private fun key(name: String, field: String): String? = tag(name)?.let { "$TAGGED_PREFIX$it.$field" }

    /** The value under [key], or `null` when there is none or no key. */
    private fun read(key: String?): String? = key?.let(prefs::getString)

    /** TASK-402: [name]'s tag as a file name ([ProfilePhotoStore]); `null` while the secret does not open. */
    fun fileTag(name: String): String? = tag(name)

    /** TASK-773: the tag of [name] in key names: an HMAC under the phone's secret. */
    private fun tag(name: String): String? {
        val secret = tagSecret() ?: return null
        val mac = Mac.getInstance(TAG_MAC)
        mac.init(SecretKeySpec(secret, TAG_MAC))
        return mac.doFinal(name.toByteArray(Charsets.UTF_8)).copyOf(TAG_BYTES)
            .joinToString("") { "%02x".format(it) }
    }

    /**
     * The tag secret, made on first use. One that is there but does not open
     * (a Keystore hiccup) is not replaced: a new one would strand every key
     * tagged under it. The turn keeps two stores of one process from each
     * making their own.
     */
    private fun tagSecret(): ByteArray? = secret ?: synchronized(SECRET_TURN) {
        val held = prefs.getString(MinApp.KEY_PROFILE_TAG_SECRET)
        if (held == null && MinApp.KEY_PROFILE_TAG_SECRET in prefs.keys()) {
            Timber.w("TASK-773: the profile tag secret does not open; the profile reads as unset")
            return null
        }
        if (held == null) {
            val fresh = ByteArray(SECRET_BYTES).also { SecureRandom().nextBytes(it) }
            prefs.putString(MinApp.KEY_PROFILE_TAG_SECRET, Base64.getEncoder().encodeToString(fresh))
        }
        prefs.getString(MinApp.KEY_PROFILE_TAG_SECRET)
            ?.let { runCatching { Base64.getDecoder().decode(it) }.getOrNull() }
            ?.takeIf { it.size == SECRET_BYTES }
            ?.also { secret = it }
    }

    /**
     * TASK-773: move the keys an earlier build left under the account name
     * (`profile.<name>.<field>`), or a restore of its backup wrote, to the
     * tagged ones. Each key goes only once its value reads back under the
     * tag, so a cut anywhere loses nothing and the next start finishes. A
     * value already under the tag wins. One that does not open is left as
     * it is.
     */
    fun moveNamedKeys() {
        for (old in prefs.keys()) {
            if (!old.startsWith(PREFIX) || old.startsWith(TAGGED_PREFIX)) continue
            val field = FIELDS.firstOrNull { old.endsWith(".$it") } ?: continue
            val name = old.removePrefix(PREFIX).removeSuffix(".$field")
            // Not a name: an account name holds no '/' (`validate_identity_name`).
            if (name.isEmpty() || '/' in name) continue
            val new = key(name, field) ?: return
            if (prefs.getString(new) == null) {
                prefs.putString(new, prefs.getString(old) ?: continue)
            }
            if (prefs.getString(new) != null) prefs.remove(old)
        }
    }

    /**
     * TASK-773: [name]'s profile as a backup carries it, under the name:
     * the tag is this phone's, and the backup already names the account.
     * [moveNamedKeys] takes it in on the phone it is restored to.
     */
    fun portable(name: String): List<Pair<String, String>> =
        FIELDS.mapNotNull { field -> read(key(name, field))?.let { "$PREFIX$name.$field" to it } }

    /** The profile status text, or `null` if not set. */
    fun statusText(id: String): String? = read(statusKey(id))

    /** Set/clear the status. Blank/`null` (after trim) — remove the entry. */
    fun setStatusText(id: String, text: String?) {
        val key = statusKey(id) ?: return
        val trimmed = text?.trim()
        if (trimmed.isNullOrEmpty()) {
            prefs.remove(key)
        } else {
            prefs.putString(key, trimmed)
        }
    }

    /**
     * The chosen avatar accent (hue 0..359), or `null` = auto (the colour is
     * derived from the name, see [org.min.android.ui.components.Avatar]). A broken
     * value → `null` (a guard, without an exception).
     */
    fun avatarHueOverride(id: String): Int? =
        read(hueKey(id))?.toIntOrNull()?.takeIf { it in 0..359 }

    /** Set/clear the hue override. `null` or outside 0..359 — remove (= auto). */
    fun setAvatarHueOverride(id: String, hue: Int?) {
        val key = hueKey(id) ?: return
        if (hue != null && hue in 0..359) {
            prefs.putString(key, hue.toString())
        } else {
            prefs.remove(key)
        }
    }

    /**
     * Free avatar colour picked on the wheel, or `null` for auto (the
     * name-derived gradient, tinted by [avatarHueOverride] when set). A
     * garbled or out-of-range value reads as auto.
     */
    fun avatarColor(id: String): AvatarColor? {
        val parts = read(colorKey(id))?.split(',') ?: return null
        val nums = parts.mapNotNull { it.toIntOrNull() }
        if (nums.size != 3 || parts.size != 3) return null
        return AvatarColor(nums[0], nums[1], nums[2]).takeIf { it.isValid() }
    }

    /** Set or clear the free avatar colour. `null` or out of range clears it (= auto). */
    fun setAvatarColor(id: String, color: AvatarColor?) {
        val key = colorKey(id) ?: return
        if (color != null && color.isValid()) {
            prefs.putString(key, "${color.h},${color.s},${color.l}")
        } else {
            prefs.remove(key)
        }
    }

    private fun AvatarColor.isValid() = h in 0..359 && s in 0..100 && l in 0..100

    /**
     * The profile photo as bytes (WebP ≤ the wire ceiling) or `null`. A broken
     * base64 string is read as "no photo" — the screen is not crashed.
     */
    fun avatarPhoto(id: String): ByteArray? {
        val raw = read(avatarPhotoKey(id)) ?: return null
        return runCatching { java.util.Base64.getDecoder().decode(raw) }.getOrNull()
    }

    /** Set/clear the profile photo. `null`/empty array — remove the entry. */
    fun setAvatarPhoto(id: String, bytes: ByteArray?) {
        val key = avatarPhotoKey(id) ?: return
        if (bytes == null || bytes.isEmpty()) {
            prefs.remove(key)
        } else {
            prefs.putString(key, java.util.Base64.getEncoder().encodeToString(bytes))
        }
    }

    /** The own avatar of [id] as every screen must draw it: photo, hue override and colour. */
    fun ownAvatar(id: String): OwnAvatarLook = OwnAvatarLook(avatarPhoto(id), avatarHueOverride(id), avatarColor(id))

    /** Wipe the whole profile of the active identity (status, accent, photo). */
    fun clear(id: String) {
        FIELDS.forEach { field -> key(id, field)?.let(prefs::remove) }
    }

    /**
     * MSGR-PROFILE: move the profile (status/accent/photo) from the old name
     * to the new one after `identity_rename`. The keys are bound to the name (its tag), so
     * without a migration the profile "disappears" on rename. Copies only the set fields,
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

    private companion object {
        const val PREFIX = "profile."

        /** Tagged keys: '/' is in no account name, so none is taken for one. */
        const val TAGGED_PREFIX = "profile.k/"
        const val STATUS = "status"
        const val HUE = "hue"
        const val COLOR = "color"
        const val AVATAR_PHOTO = "avatar_webp"
        val FIELDS = listOf(STATUS, HUE, COLOR, AVATAR_PHOTO)
        const val TAG_MAC = "HmacSHA256"

        /** 128 bits of the MAC name a key. */
        const val TAG_BYTES = 16
        const val SECRET_BYTES = 32
        val SECRET_TURN = Any()
    }
}
