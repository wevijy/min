// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

/**
 * Minimal key-value backing for [ContactStore]. The app implementation is
 * on top of `SharedPreferences`; the test uses an in-memory one. Kept apart for a plain-JVM
 * unit test (like [ContactHash]).
 */
interface ContactPrefs {
    fun getString(key: String): String?
    fun putString(key: String, value: String)
    fun remove(key: String)

    /**
     * TASK-593: every key held, for a pass that finds what to drop. The
     * default is for in-memory fakes that never need one; the app's
     * implementation lists its file.
     */
    fun keys(): Set<String> = emptySet()
}

/**
 * Persistent address book: the list of contacts ([contacts]) and an alias
 * (a human-readable name) per LXMF dest-hash. The name is a **device-local UI label** (not a network artifact;
 * advisor) — it survives a restart, so that chats are not shown as a hex
 * placeholder. An empty/`null` name deletes the record.
 */
/** TASK-568: the key the address book's snapshot lives under in the store. */
const val CONTACTS_SNAPSHOT_KEY = "android.contacts"

/**
 * TASK-683: the address book's snapshot is of a layout a newer Min wrote.
 * Not read, and the book is left as it was; the UI asks to update Min.
 */
class NewerContactSnapshotException(val version: Int) :
    IllegalStateException("contacts snapshot version $version is newer than this build")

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
    private fun profileAtKey(hash: String) = "contact.$hash.profile_at"
    private fun trustBannerClosedKey(hash: String) = "contact.$hash.trust_banner_closed"
    private fun cardImportedAtKey(hash: String) = "contact.$hash.card_imported_at"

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
     * The user's alias, else the name the address's announce or intro card
     * carried ([cachedName]). The chat list's order after the live announce;
     * for any address, a stranger's announce included.
     */
    fun displayName(hash: String): String? = nameFor(hash) ?: cachedName(hash)

    /**
     * TASK-441: the name outside the app — the missed notification (the lock
     * screen too) and the chat its tap opens. A saved contact goes by
     * [displayName]: before this the two knew only the alias, and a contact
     * added by NFC showed up as "43…". Any other address gets `null`: its
     * announced name is the sender's own claim (TASK-266), so a stranger
     * calling itself "Mom" does not reach the shade under that name.
     */
    fun trustedName(hash: String): String? = displayName(hash)?.takeIf { isContact(hash) }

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
     * TASK-619: the name and status [hash] sent over the pair, kept when
     * they are later than the last kept by their signed send time
     * ([sentAtMs]) — a profile can arrive after a newer one. A blank name
     * keeps the one there; a blank status clears it. The user's alias stays
     * above both ([displayName]). `true` when this one was kept.
     */
    fun keepProfile(hash: String, name: String, status: String, sentAtMs: Long): Boolean {
        val last = prefs.getString(profileAtKey(hash))?.toLongOrNull()
        if (last != null && last >= sentAtMs) return false
        prefs.putString(profileAtKey(hash), sentAtMs.toString())
        if (name.isNotBlank()) setCachedName(hash, name)
        setCachedStatus(hash, status)
        return true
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

    /**
     * Set/update the alias. `null`/blank (after trim) — delete the record.
     * A name the user gives makes the address a contact (TASK-396); clearing
     * the name does not take it off the list.
     */
    fun setName(hash: String, name: String?) {
        val trimmed = name?.trim()
        if (trimmed.isNullOrEmpty()) {
            prefs.remove(key(hash))
        } else {
            prefs.putString(key(hash), trimmed)
            addContact(hash)
        }
    }

    /**
     * TASK-396: the people the user added — by card (QR, tap, link), by
     * "Add" on Nearby, or by naming them. One sealed csv under
     * [CONTACTS_KEY], the same layout as `ChatPinStore` and for the same
     * reason: key names are not sealed, and a flag per hash would add a
     * readable "these are my contacts" list to `min_prefs.xml`.
     */
    fun contacts(): Set<String> =
        prefs.getString(CONTACTS_KEY)
            ?.split(CONTACTS_SEP)
            ?.filter { it.isNotBlank() }
            ?.toSet()
            .orEmpty()

    /** On the list, or named by the user before the list existed. */
    fun isContact(hash: String): Boolean = hash in contacts() || nameFor(hash) != null

    /** Put [hash] on the list. Idempotent: an address already there writes nothing. */
    fun addContact(hash: String) = writeContacts(contacts() + hash)

    /**
     * An alias set before the list existed made a contact then (`isContact`
     * read the alias); put those of [hashes] on the list, one write at most.
     */
    fun adoptAliased(hashes: Iterable<String>) =
        writeContacts(contacts() + hashes.filter { nameFor(it) != null })

    private fun writeContacts(next: Set<String>) {
        if (next == contacts()) return
        if (next.isEmpty()) {
            prefs.remove(CONTACTS_KEY)
        } else {
            // The separator is safe: a dest-hash is hex.
            prefs.putString(CONTACTS_KEY, next.joinToString(CONTACTS_SEP))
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

    /**
     * TASK-691 (decision 2026-12-13): the "not verified" strip of
     * this contact's chat was closed with ✕, and stays hidden there. A name
     * shared with another contact brings it back whatever this says
     * (`trustBannerShown`).
     */
    fun isTrustBannerClosed(hash: String): Boolean = prefs.getString(trustBannerClosedKey(hash)) == "1"

    /**
     * TASK-691: when [hash]'s card was last imported here. The import stamps
     * the peer's `known_destinations` row "heard now", so a "last heard" at
     * or before this moment is the card, not the peer ([heardAfterCard]).
     */
    fun cardImportedAt(hash: String): Long? = prefs.getString(cardImportedAtKey(hash))?.toLongOrNull()

    /** Records that [hash]'s card was imported at [atMs]. */
    fun markCardImported(hash: String, atMs: Long) {
        prefs.putString(cardImportedAtKey(hash), atMs.toString())
    }

    /** Closes the "not verified" strip of [hash]'s chat for good. */
    fun closeTrustBanner(hash: String) {
        prefs.putString(trustBannerClosedKey(hash), "1")
    }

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

    /**
     * TASK-865: everybody blocked, read from the marks themselves: a request blocked
     * before its first message is in no chat and on no contact list.
     */
    fun blocked(): Set<String> =
        prefs.keys().mapNotNull { BLOCK_MARK.matchEntire(it)?.groupValues?.get(1) }.filter(::isBlocked).toSet()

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
     * TASK-593: drop the name and status announced by someone who is not a
     * contact. Strangers' announces no longer write them; this clears those
     * written before, whose key names also listed the strangers' addresses
     * in `min_prefs.xml`. Returns how many entries went.
     */
    fun purgeStrangerNames(keep: Set<String> = emptySet()): Int {
        var gone = 0
        for (k in prefs.keys()) {
            val hash = STRANGER_HEARD.matchEntire(k)?.groupValues?.get(1) ?: continue
            // TASK-619: an open request's name came over its pair, not an announce.
            if (isContact(hash) || hash in keep) continue
            prefs.remove(k)
            gone++
        }
        return gone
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
        prefs.remove(profileAtKey(hash))
        prefs.remove(trustBannerClosedKey(hash))
        prefs.remove(cardImportedAtKey(hash))
        writeContacts(contacts() - hash)
    }

    /**
     * TASK-568: everything this book keeps of the account — the list, and
     * per address the alias, names, status, "verified", blocked, mutes —
     * as bytes for the backup (`NodeApi.accountStateSet`, under
     * [CONTACTS_SNAPSHOT_KEY]). Values as read, i.e. unsealed: the store seals the
     * snapshot itself, and [restoreSnapshot] seals them again under this
     * phone's key.
     */
    fun snapshot(): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        java.io.DataOutputStream(out).use { data ->
            data.writeByte(SNAPSHOT_VERSION)
            val keys = prefs.keys().filter(::isAccountKey).sorted()
            val entries = keys.mapNotNull { k -> prefs.getString(k)?.let { k to it } }
            data.writeInt(entries.size)
            for ((k, v) in entries) {
                writeText(data, k)
                writeText(data, v)
            }
        }
        return out.toByteArray()
    }

    /**
     * TASK-568: put back what [snapshot] took, after a restore: the book
     * becomes the snapshot's — its records written, records of addresses
     * it does not hold (an account restored over) removed. How many values
     * were written; a key that is not this book's is skipped. `null` when
     * the snapshot was not applied: one of an older version or a cut one
     * changes nothing (TASK-732 review: the restore must not count such a
     * book as put in place; an empty book that applied is 0, not null).
     *
     * @throws NewerContactSnapshotException TASK-683: the snapshot is of a
     *   version past [SNAPSHOT_VERSION]; the book is not touched. It used to
     *   read as "nothing written", the same 0 as an empty book.
     */
    fun restoreSnapshot(bytes: ByteArray): Int? {
        bytes.firstOrNull()?.toInt()?.let { version ->
            if (version > SNAPSHOT_VERSION) throw NewerContactSnapshotException(version)
        }
        val entries = runCatching {
            java.io.DataInputStream(bytes.inputStream()).use { data ->
                require(data.readByte().toInt() == SNAPSHOT_VERSION)
                val n = data.readInt()
                require(n in 0..SNAPSHOT_MAX_ENTRIES)
                List(n) { readText(data) to readText(data) }.also { require(data.read() == -1) }
            }
        }.getOrElse { return null }
        val ours = entries.filter { (k, _) -> isAccountKey(k) }
        val kept = ours.mapTo(HashSet()) { it.first }
        for (k in prefs.keys().filter(::isAccountKey)) if (k !in kept) prefs.remove(k)
        for ((k, v) in ours) prefs.putString(k, v)
        return ours.size
    }

    private companion object {
        const val CONTACTS_KEY = "contacts.list"
        const val CONTACTS_SEP = ","

        /** TASK-568: the layout of [snapshot]; another one is not read. */
        const val SNAPSHOT_VERSION = 1

        /** TASK-568: a cap against a corrupt count; far above any address book. */
        const val SNAPSHOT_MAX_ENTRIES = 1_000_000

        /** Whether [key] is this book's: the list, or a record of an address. */
        fun isAccountKey(key: String): Boolean = key == CONTACTS_KEY || key.startsWith("contact.")

        fun writeText(data: java.io.DataOutputStream, text: String) {
            val bytes = text.toByteArray(Charsets.UTF_8)
            data.writeInt(bytes.size)
            data.write(bytes)
        }

        fun readText(data: java.io.DataInputStream): String {
            val n = data.readInt()
            require(n in 0..data.available())
            return ByteArray(n).also { data.readFully(it) }.toString(Charsets.UTF_8)
        }

        /** The keys an announce wrote: [cachedNameKey] and [cachedStatusKey]. */
        val BLOCK_MARK = Regex("""contact\.([0-9a-f]+)\.blocked""")
        val STRANGER_HEARD = Regex("""contact\.([0-9a-f]+)\.(cached_name|cached_status|profile_at)""")
    }
}
