// SPDX-License-Identifier: Apache-2.0
package org.min.android

/** Роль текущего юзера в MLS-группе. UI-soft policy (MLS сам ролей не знает). */
enum class GroupRole(val wire: String) {
    Owner("owner"),
    Admin("admin"),
    Member("member");

    /** GROUP-ROLES S7: стабильный wire-байт (зеркало `roles::Role::to_u8`). */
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

        /** GROUP-ROLES S7: из FFI wire-байта (`Role::to_u8`); unknown ⇒ Member (fail-safe). */
        fun fromU8(b: UByte): GroupRole = when (b.toInt()) {
            0 -> Owner
            1 -> Admin
            else -> Member
        }
    }
}

/**
 * GROUP-FS F11-S2: device-local UI-метаданные MLS-группы (name, member-list,
 * role). MLS не передаёт UI-имя через Welcome — каждый member называет
 * группу у себя сам, как в Signal до 2020. Привязка по `group_id_hex`
 * (lowercase). Sealed at-rest через [SealingContactPrefs] (SEC-1c) —
 * имя группы и список членов = PII.
 *
 * Reuses [ContactPrefs] interface (тот же sealing-шов), чтобы не дублировать
 * SealingContactPrefs.
 *
 * `allGroupIds()` поддерживается через отдельный csv-индекс `groups.index`
 * (atomicity caveat: если процесс упадёт между записью имени и обновлением
 * индекса — данные останутся, но группа не покажется в списке; перезапись
 * имени её восстановит).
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

    /** Сохранённое имя группы, либо `null` (тогда UI рисует hex prefix). */
    fun nameFor(groupIdHex: String): String? = prefs.getString(nameKey(groupIdHex))

    /** Задать/обновить имя. `null`/blank (после trim) — удалить запись. */
    fun setName(groupIdHex: String, name: String?) {
        val trimmed = name?.trim()
        if (trimmed.isNullOrEmpty()) {
            prefs.remove(nameKey(groupIdHex))
        } else {
            prefs.putString(nameKey(groupIdHex), trimmed)
            addToIndex(groupIdHex)
        }
    }

    /** Роль текущего юзера в группе. По умолчанию `Member`. */
    fun roleFor(groupIdHex: String): GroupRole =
        GroupRole.fromWire(prefs.getString(roleKey(groupIdHex)))

    /** Установить роль. Owner — для созданной нами группы, Member — для Welcome'нутой. */
    fun setRole(groupIdHex: String, role: GroupRole) {
        prefs.putString(roleKey(groupIdHex), role.wire)
        addToIndex(groupIdHex)
    }

    /**
     * Известные на UI-стороне члены группы (LXMF dest-hash в hex, lowercase).
     * Обновляется по `NodeEvent::GroupCreated` (initial) + `GroupMemberAdded`
     * (incremental). Insertion-ordered, dedup.
     */
    fun knownMembers(groupIdHex: String): List<String> {
        val csv = prefs.getString(membersKey(groupIdHex)) ?: return emptyList()
        return csv.split(',').filter { it.isNotBlank() }
    }

    /** Добавить члена. Idempotent (dedup). Hex нормализуется в lowercase. */
    fun addKnownMember(groupIdHex: String, memberHashHex: String) {
        val norm = memberHashHex.trim().lowercase()
        if (norm.isEmpty()) return
        val current = LinkedHashSet(knownMembers(groupIdHex))
        if (current.add(norm)) {
            prefs.putString(membersKey(groupIdHex), current.joinToString(","))
            addToIndex(groupIdHex)
        }
    }

    /** Удалить члена (F8 leave/remove). */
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

    /** Все известные `group_id_hex` (для главного экрана списка групп). */
    fun allGroupIds(): List<String> {
        val csv = prefs.getString(indexKey) ?: return emptyList()
        return csv.split(',').filter { it.isNotBlank() }
    }

    /** Полностью забыть группу (F8 leave): wipes name + role + members + index entry. */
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
