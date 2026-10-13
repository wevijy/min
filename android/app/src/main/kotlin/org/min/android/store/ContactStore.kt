// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

/**
 * Minimal key-value backing for [ContactStore]. The app implementation is
 * on top of `SharedPreferences`; the test uses an in-memory one. Kept apart for a plain-JVM
 * unit test (like [ContactHash]/[ConnStatus]).
 */
interface ContactPrefs {
    fun getString(key: String): String?
    fun putString(key: String, value: String)
    fun remove(key: String)
}

/**
 * Persistent address book: an alias (a human-readable name) per LXMF
 * dest-hash. The name is a **device-local UI label** (not a network artifact;
 * advisor) — it survives a restart, so that chats are not shown as a hex
 * placeholder. An empty/`null` name deletes the record.
 */
class ContactStore(private val prefs: ContactPrefs) {

    private fun key(hash: String) = "contact.$hash"
    private fun cachedNameKey(hash: String) = "contact.$hash.cached_name"
    private fun verifiedKey(hash: String) = "contact.$hash.verified"
    private fun ttlKey(hash: String) = "contact.$hash.ttl_s"
    private fun mutedKey(hash: String) = "contact.$hash.muted"
    private fun blockedKey(hash: String) = "contact.$hash.blocked"
    private fun nossKey(hash: String) = "contact.$hash.noss"
    private fun nofwdKey(hash: String) = "contact.$hash.nofwd"
    private fun avatarKey(hash: String) = "contact.$hash.avatar_webp"
    private fun cachedStatusKey(hash: String) = "contact.$hash.cached_status"
    private fun unverifiedAckKey(hash: String) = "contact.$hash.unverified_ack"

    /** The stored alias, or `null` if not set. */
    fun nameFor(hash: String): String? = prefs.getString(key(hash))

    /**
     * FT-net3 bug-3a: the peer's last name from its announce (`app_data`).
     * Separate from the user alias [nameFor] — this is a network artifact, not a manual
     * label. Used as a fallback in `nameFor`, so that after a restart the
     * chat is not shown as a hex placeholder until a new announce arrives (the volatile
     * `nearbyMap` is empty at startup). Sealed at rest (SEC-1c).
     */
    fun cachedName(hash: String): String? = prefs.getString(cachedNameKey(hash))

    /**
     * Save/clear the cached announce name (blank/null — delete).
     *
     * `ANNOUNCE-DRIVEN-KEYSTORE-WRITE-ON-MAIN`: the write was unconditional, and it is called
     * from the reducer on **every** incoming announce, the pace of which
     * is set by the network. Each one is a GCM seal under the Keystore key plus a prefs commit,
     * almost always with the same value. The comparison before the write removes the
     * pace; the write itself stays exactly where the value has really
     * changed.
     */
    fun setCachedName(hash: String, name: String?) {
        setIfChanged(cachedNameKey(hash), name?.trim())
    }

    /**
     * MSGR-PROFILE: the peer's last status from its announce (`app_data`
     * profile-v1 `status_text`). Like [cachedName], a network artifact (not a
     * manual label), sealed at rest (SEC-1c). `null` if the peer did not set a
     * status or sent a legacy plain-name announce.
     */
    fun cachedStatus(hash: String): String? = prefs.getString(cachedStatusKey(hash))

    /**
     * Save/clear the cached announce status (blank/null — delete).
     * The comparison before the write — see [setCachedName].
     */
    fun setCachedStatus(hash: String, status: String?) {
        setIfChanged(cachedStatusKey(hash), status?.trim())
    }

    /**
     * Write the value only if it differs from the stored one.
     *
     * A read costs one unseal, a write — a seal plus a commit; on the path that
     * drives the network, the difference between "always two writes" and "usually two reads"
     * is the cure for `ANNOUNCE-DRIVEN-KEYSTORE-WRITE-ON-MAIN`.
     */
    private fun setIfChanged(key: String, value: String?) {
        val current = prefs.getString(key)
        if (value.isNullOrEmpty()) {
            if (current != null) prefs.remove(key)
        } else if (current != value) {
            prefs.putString(key, value)
        }
    }

    /**
     * SEC-15 TOFU: whether the user confirmed sending to THIS (still unverified)
     * contact. `true` after "Send anyway" in the confirmation
     * dialog — so as not to ask again for every message.
     * Bound to the **dest-hash**; QR verification makes the flag irrelevant
     * (a verified contact does not show the dialog). Sealed at rest (SEC-1c).
     */
    fun unverifiedAck(hash: String): Boolean = prefs.getString(unverifiedAckKey(hash)) == "1"

    /** Mark/unmark the send ack for an unverified contact. */
    fun setUnverifiedAck(hash: String, ack: Boolean) {
        if (ack) {
            prefs.putString(unverifiedAckKey(hash), "1")
        } else {
            prefs.remove(unverifiedAckKey(hash))
        }
    }

    /** Set/update the alias. `null`/blank (after trim) — delete the record. */
    fun setName(hash: String, name: String?) {
        val trimmed = name?.trim()
        if (trimmed.isNullOrEmpty()) {
            prefs.remove(key(hash))
        } else {
            prefs.putString(key(hash), trimmed)
        }
    }

    /**
     * MSGR-VERIFY: whether the identity of the contact is confirmed out-of-band
     * (safety-number comparison / personal QR scan). The flag is bound to the
     * **dest-hash**, not to the name: an identity rotation = another dest-hash =
     * `false` again (trust cannot be inherited by a changed key).
     * Independent of the name's lifecycle — the dest-hash cryptographically commits to the
     * pubkey, so deleting the UI label does not change the crypto fact.
     */
    fun isVerified(hash: String): Boolean = prefs.getString(verifiedKey(hash)) == "1"

    /** Mark/unmark verified for a dest-hash. Stored sealed (SEC-1c). */
    fun setVerified(hash: String, verified: Boolean) {
        if (verified) {
            prefs.putString(verifiedKey(hash), "1")
        } else {
            prefs.remove(verifiedKey(hash))
        }
    }

    /**
     * MSGR-EPHEMERAL E1b: per-chat TTL of "disappearing" messages in seconds,
     * or `null` if disabled. Bound to the **dest-hash** (like verified):
     * an identity rotation = another dest-hash = off again. A broken/incomplete
     * value → `null` (guard, no exception). Stored sealed at rest
     * (SEC-1c) — the backing prefs are wrapped in [SealingContactPrefs] in NodeViewModel.
     */
    fun ttlSeconds(hash: String): Int? =
        prefs.getString(ttlKey(hash))?.toIntOrNull()?.takeIf { it > 0 }

    /** Set the TTL (sec) for a dest-hash. `null`/≤0 — disable (delete the key). */
    fun setTtlSeconds(hash: String, secs: Int?) {
        if (secs != null && secs > 0) {
            prefs.putString(ttlKey(hash), secs.toString())
        } else {
            prefs.remove(ttlKey(hash))
        }
    }

    /**
     * MSGR-BLOCK (mute-only): whether notifications about missed
     * messages from a dest-hash are muted. Bound to the **dest-hash** (like verified):
     * an identity rotation = another dest-hash = NOT muted again.
     * Messages are still accepted (mute ≠ block); only the
     * missed notification ([MinService.onInboundLxmf]) is silenced. Sealed at rest
     * (SEC-1c) — the backing prefs are wrapped in [SealingContactPrefs] in NodeViewModel.
     */
    fun isMuted(hash: String): Boolean = prefs.getString(mutedKey(hash)) == "1"

    /** Mark/unmark mute for a dest-hash. Stored sealed (SEC-1c). */
    fun setMuted(hash: String, muted: Boolean) {
        if (muted) {
            prefs.putString(mutedKey(hash), "1")
        } else {
            prefs.remove(mutedKey(hash))
        }
    }

    /**
     * MSGR-BLOCK (full block, vs mute-only): incoming messages from
     * this dest-hash are hidden from the UI chats (not shown in
     * `chats`/`messages`). Decryption still happens (needed for PROOF/
     * transport stability; the mesh protocol is NOT bypassed), but the Bubble
     * does not appear and the preview is not updated. Bound to the **dest-hash**:
     * an identity rotation = another dest-hash = NOT blocked again
     * (a block cannot be inherited onto a changed key, like verified).
     * Sealed at rest (SEC-1c) — the backing prefs are wrapped in [SealingContactPrefs].
     * Mute (≠ block): `isMuted` only silences the notification on a miss; block
     * hides the chat completely.
     */
    fun isBlocked(hash: String): Boolean = prefs.getString(blockedKey(hash)) == "1"

    /** Mark/unmark block for a dest-hash. Stored sealed (SEC-1c). */
    fun setBlocked(hash: String, blocked: Boolean) {
        if (blocked) {
            prefs.putString(blockedKey(hash), "1")
        } else {
            prefs.remove(blockedKey(hash))
        }
    }

    /**
     * SCRSEC-2 A: whether THIS counterpart (via their own toggle A) asked not to take
     * screenshots of our chat (`min:noss`). Bound to the **dest-hash** (like
     * verified/muted): an identity rotation = another dest-hash = NOT asked again.
     * When `true` the UI sets FLAG_SECURE on the chat screen with this peer. Sealed
     * at rest (SEC-1c) — the backing prefs are wrapped in [SealingContactPrefs].
     */
    fun peerNoScreenshot(hash: String): Boolean = prefs.getString(nossKey(hash)) == "1"

    /**
     * FWD-POLICY (unit 15): whether THIS counterpart asked not to move its
     * messages out of the chat (`min:nofwd`, the same policy package as `noss`).
     * When `true` the UI hides actions that copy its message outward
     * (today — "Save to favourites"). Bound to the dest-hash, as everything
     * else; sealed at rest (SEC-1c).
     */
    fun peerNoForward(hash: String): Boolean = prefs.getString(nofwdKey(hash)) == "1"

    /**
     * MSGR-PROFILE (unit 16): the counterpart's micro-avatar (WebP bytes from
     * `min:avatar`). Bound to the dest-hash, as everything else; sealed at rest
     * (SEC-1c). Broken base64 is read as "no photo" — we do not crash the list.
     */
    fun peerAvatar(hash: String): ByteArray? {
        val raw = prefs.getString(avatarKey(hash)) ?: return null
        return runCatching { java.util.Base64.getDecoder().decode(raw) }.getOrNull()
    }

    /** Save/clear the peer's avatar (from `AvatarReceived`). */
    fun setPeerAvatar(hash: String, bytes: ByteArray?) {
        if (bytes == null || bytes.isEmpty()) {
            prefs.remove(avatarKey(hash))
        } else {
            prefs.putString(avatarKey(hash), java.util.Base64.getEncoder().encodeToString(bytes))
        }
    }

    /** Save/clear the peer's nofwd policy (from `ScreenPolicyReceived`). */
    fun setPeerNoForward(hash: String, noForward: Boolean) {
        if (noForward) {
            prefs.putString(nofwdKey(hash), "1")
        } else {
            prefs.remove(nofwdKey(hash))
        }
    }

    /** Save/clear the peer's noss policy (from `ScreenPolicyReceived`). */
    fun setPeerNoScreenshot(hash: String, noScreenshot: Boolean) {
        if (noScreenshot) {
            prefs.putString(nossKey(hash), "1")
        } else {
            prefs.remove(nossKey(hash))
        }
    }

    /**
     * UX-D-slice3: fully forget a contact — wipe ALL device-local
     * labels by dest-hash (alias/cached-name/verified/ttl/mute/block/noss).
     * Paired with Rust `NodeApi.forget_contact` (which clears inbox/outbox/
     * known_destinations/path_table/ratchet); here is the Android side.
     * Idempotent: absent keys are `remove`d without error.
     */
    fun forget(hash: String) {
        prefs.remove(key(hash))
        prefs.remove(cachedNameKey(hash))
        prefs.remove(verifiedKey(hash))
        prefs.remove(ttlKey(hash))
        prefs.remove(mutedKey(hash))
        prefs.remove(blockedKey(hash))
        prefs.remove(nossKey(hash))
        prefs.remove(nofwdKey(hash))
        prefs.remove(avatarKey(hash))
        prefs.remove(cachedStatusKey(hash))
        prefs.remove(unverifiedAckKey(hash))
    }
}
