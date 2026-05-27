package org.min.android

/** Роль текущего юзера в MLS-группе. UI-soft policy (MLS сам ролей не знает). */
enum class GroupRole(val wire: String) {
    Owner("owner"),
    Admin("admin"),
    Member("member");

    companion object {
        fun fromWire(s: String?): GroupRole = when (s) {
            "owner" -> Owner
            "admin" -> Admin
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
}
