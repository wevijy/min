// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

/** The current user's role in an MLS group. A UI-soft policy (MLS itself knows no roles). */
enum class GroupRole(val wire: String) {
    Owner("owner"),
    Admin("admin"),
    Member("member");

    /** GROUP-ROLES S7: a stable wire byte (a mirror of `roles::Role::to_u8`). */
    fun toU8(): UByte = when (this) {
        Owner -> 0u
        Admin -> 1u
        Member -> 2u
    }

    companion object {
        fun fromWire(s: String?): GroupRole = when (s) {
            "owner" -> Owner
            "admin" -> Admin
            else -> Member
        }

        /** GROUP-ROLES S7: from the FFI wire byte (`Role::to_u8`); unknown ⇒ Member (fail-safe). */
        fun fromU8(b: UByte): GroupRole = when (b.toInt()) {
            0 -> Owner
            1 -> Admin
            else -> Member
        }
    }
}

/**
 * GROUP-FS F11-S2: device-local UI metadata of an MLS group (name, member list,
 * role). MLS does not carry the UI name through the Welcome — each member names the
 * group on its own side, as in Signal before 2020. Keyed by `group_id_hex`
 * (lowercase). Sealed at rest via [SealingContactPrefs] (SEC-1c) —
 * the group name and the member list are PII.
 *
 * Reuses the [ContactPrefs] interface (the same sealing seam), so as not to duplicate
 * SealingContactPrefs.
 *
 * `allGroupIds()` is supported through a separate csv index `groups.index`
 * (atomicity caveat: if the process dies between writing the name and updating the
 * index, the data survives but the group will not show in the list; rewriting the
 * name will restore it).
 */
class GroupStore(private val prefs: ContactPrefs) {

    private fun gid(s: String) = s.trim().lowercase()
    private fun nameKey(g: String) = "group.${gid(g)}.name"
    private fun roleKey(g: String) = "group.${gid(g)}.role"
    private fun membersKey(g: String) = "group.${gid(g)}.members"
    private val indexKey = "groups.index"

    /**
     * UX-bug-2: persistent FIFO queue of names awaiting their `GroupCreated`
     * event. In-memory mirror lives in `NodeViewModel.pendingCreateNames`;
     * sealed prefs is the crash-safe shadow so the name survives a process
     * death between `createGroup()` and the async owner-path event. CSV of
     * `<ts_ms>:<percent_encoded_name>` entries, FIFO-order.
     */
    private val pendingNamesKey = "groups.pending_names.queue"

    /** The saved group name, or `null` (then the UI draws the hex prefix). */
    fun nameFor(groupIdHex: String): String? = prefs.getString(nameKey(groupIdHex))

    /** Set / update the name. `null` / blank (after trim) — delete the entry. */
    fun setName(groupIdHex: String, name: String?) {
        val trimmed = name?.trim()
        if (trimmed.isNullOrEmpty()) {
            prefs.remove(nameKey(groupIdHex))
        } else {
            prefs.putString(nameKey(groupIdHex), trimmed)
            addToIndex(groupIdHex)
        }
    }

    /** The current user's role in the group. Defaults to `Member`. */
    fun roleFor(groupIdHex: String): GroupRole =
        GroupRole.fromWire(prefs.getString(roleKey(groupIdHex)))

    /** Set the role. Owner — for a group we created, Member — for a Welcome'd one. */
    fun setRole(groupIdHex: String, role: GroupRole) {
        prefs.putString(roleKey(groupIdHex), role.wire)
        addToIndex(groupIdHex)
    }

    /**
     * Members of the group known on the UI side (LXMF dest-hash in hex, lowercase).
     * Updated by `NodeEvent::GroupCreated` (initial) + `GroupMemberAdded`
     * (incremental). Insertion-ordered, dedup.
     */
    fun knownMembers(groupIdHex: String): List<String> {
        val csv = prefs.getString(membersKey(groupIdHex)) ?: return emptyList()
        return csv.split(',').filter { it.isNotBlank() }
    }

    /** Add a member. Idempotent (dedup). The hex is normalised to lowercase. */
    fun addKnownMember(groupIdHex: String, memberHashHex: String) {
        val norm = memberHashHex.trim().lowercase()
        if (norm.isEmpty()) return
        val current = LinkedHashSet(knownMembers(groupIdHex))
        if (current.add(norm)) {
            prefs.putString(membersKey(groupIdHex), current.joinToString(","))
            addToIndex(groupIdHex)
        }
    }

    /** Remove a member (F8 leave / remove). */
    fun removeKnownMember(groupIdHex: String, memberHashHex: String) {
        val norm = memberHashHex.trim().lowercase()
        val current = LinkedHashSet(knownMembers(groupIdHex))
        if (current.remove(norm)) {
            if (current.isEmpty()) {
                prefs.remove(membersKey(groupIdHex))
            } else {
                prefs.putString(membersKey(groupIdHex), current.joinToString(","))
            }
        }
    }

    /** All known `group_id_hex` values (for the main group list screen). */
    fun allGroupIds(): List<String> {
        val csv = prefs.getString(indexKey) ?: return emptyList()
        return csv.split(',').filter { it.isNotBlank() }
    }

    /** Fully forget a group (F8 leave): wipes name + role + members + index entry. */
    fun forget(groupIdHex: String) {
        val g = gid(groupIdHex)
        prefs.remove(nameKey(g))
        prefs.remove(roleKey(g))
        prefs.remove(membersKey(g))
        removeFromIndex(g)
    }

    private fun addToIndex(groupIdHex: String) {
        val g = gid(groupIdHex)
        val current = LinkedHashSet(allGroupIds())
        if (current.add(g)) {
            prefs.putString(indexKey, current.joinToString(","))
        }
    }

    private fun removeFromIndex(groupIdHex: String) {
        val g = gid(groupIdHex)
        val current = LinkedHashSet(allGroupIds())
        if (current.remove(g)) {
            if (current.isEmpty()) {
                prefs.remove(indexKey)
            } else {
                prefs.putString(indexKey, current.joinToString(","))
            }
        }
    }

    // === UX-bug-2: persistent pendingCreateNames queue ===

    /**
     * UX-bug-2: load the FIFO queue of pending create-names (oldest-first)
     * along with their creation timestamp (ms since epoch). Names whose
     * percent-decoding fails are silently skipped (corruption-tolerant).
     */
    fun loadPendingCreateNames(): List<PendingCreateName> {
        val csv = prefs.getString(pendingNamesKey) ?: return emptyList()
        val out = ArrayList<PendingCreateName>()
        for (entry in csv.split(',')) {
            if (entry.isBlank()) continue
            val idx = entry.indexOf(':')
            if (idx <= 0) continue
            val ts = entry.substring(0, idx).toLongOrNull() ?: continue
            val name = runCatching { percentDecode(entry.substring(idx + 1)) }
                .getOrNull() ?: continue
            if (name.isEmpty()) continue
            out.add(PendingCreateName(name = name, createdAtMs = ts))
        }
        return out
    }

    /**
     * UX-bug-2: append a fresh pending name to the tail of the persisted
     * FIFO queue (mirror of in-memory `ArrayDeque.addLast`). `nowMs` —
     * caller-supplied wallclock; tests inject deterministic values.
     */
    fun addPendingCreateName(name: String, nowMs: Long) {
        val trimmed = name.trim()
        if (trimmed.isEmpty()) return
        val current = loadPendingCreateNames().toMutableList()
        current.add(PendingCreateName(name = trimmed, createdAtMs = nowMs))
        writePendingCreateNames(current)
    }

    /**
     * UX-bug-2: full-rewrite the persisted queue from the given snapshot.
     * Used after an in-memory `removeFirstOrNull` / `remove` to keep the
     * persisted shadow consistent. Empty list — clear the key entirely.
     */
    fun replacePendingCreateNames(items: List<PendingCreateName>) {
        writePendingCreateNames(items)
    }

    /**
     * UX-bug-2: drop entries whose `createdAtMs` is older than
     * `nowMs - maxAgeMs`. Returns the surviving list (also persisted).
     * Used at VM init to evict stale names where the corresponding
     * `GroupCreated` event will never arrive (e.g. Rust process forgot
     * the request across reboot).
     */
    fun prunePendingCreateNames(nowMs: Long, maxAgeMs: Long): List<PendingCreateName> {
        val cutoff = nowMs - maxAgeMs
        val survivors = loadPendingCreateNames().filter { it.createdAtMs >= cutoff }
        writePendingCreateNames(survivors)
        return survivors
    }

    private fun writePendingCreateNames(items: List<PendingCreateName>) {
        if (items.isEmpty()) {
            prefs.remove(pendingNamesKey)
            return
        }
        val csv = items.joinToString(",") { "${it.createdAtMs}:${percentEncode(it.name)}" }
        prefs.putString(pendingNamesKey, csv)
    }

    /** Percent-encode `%`, `,`, `:` so a name with any of them survives CSV roundtrip. */
    private fun percentEncode(s: String): String {
        val sb = StringBuilder(s.length)
        for (ch in s) {
            when (ch) {
                '%' -> sb.append("%25")
                ',' -> sb.append("%2C")
                ':' -> sb.append("%3A")
                else -> sb.append(ch)
            }
        }
        return sb.toString()
    }

    private fun percentDecode(s: String): String {
        if ('%' !in s) return s
        val sb = StringBuilder(s.length)
        var i = 0
        while (i < s.length) {
            val ch = s[i]
            if (ch == '%' && i + 2 < s.length) {
                val hex = s.substring(i + 1, i + 3)
                val code = hex.toInt(16) // throws on bad hex → caller treats as corruption
                sb.append(code.toChar())
                i += 3
            } else {
                sb.append(ch)
                i++
            }
        }
        return sb.toString()
    }
}

/**
 * UX-bug-2: one persisted entry of the pending-create-names queue.
 * `createdAtMs` is the wallclock at the moment of [GroupStore.addPendingCreateName];
 * used to evict stale entries after a process death + Rust state loss
 * (default cutoff = 5 min, defined by caller).
 */
data class PendingCreateName(val name: String, val createdAtMs: Long)
