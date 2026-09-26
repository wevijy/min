// SPDX-License-Identifier: Apache-2.0
package org.min.android

/**
 * GROUP-FS F11-S4a: pure (side-effects ограничены [GroupStore] + queue mutation)
 * редьюсер MLS-event'ов в [GroupStore]. Вынесен из `NodeViewModel.reduce` для
 * unit-тестируемости без AndroidViewModel-фреймворка. Никакого Compose/StateFlow.
 *
 * **Дискриминатор owner-vs-welcomed (advisor 2026-05-27):** `members.len()==1`
 * И единственный член = мы → owner path; иначе → welcomed (Welcome'нули нас в
 * существующую группу). Источник истины: `min-node::events.rs:206-209` — owner
 * после `create_group` эмит `members=[me]` (без приглашённых).
 *
 * **Invariant:** `me` НИКОГДА не попадает в `GroupStore.knownMembers` (там
 * только другие). Hard-fail `require` ловит баги один раз; silent ignore
 * скрывал бы их.
 */
object GroupReducer {

    /**
     * `NodeEvent::GroupCreated` reducer. Side-effects:
     * - **Owner path** (`others.isEmpty()`): pop первое имя из [pendingNames]
     *   (если есть) → `setName`; `setRole(Owner)`. Если очередь пуста (race /
     *   рестарт), имя не задаётся — UI покажет `Group <prefix>`.
     * - **Welcomed path:** `setRole(Member)`; добавить `others` в
     *   knownMembers.
     *
     * F11-S2: `previousMembership` — sticky F9-флаг из Rust. Возвращает
     * `true` ⇔ событие = rejoin (welcomed-path && previousMembership=true).
     * Caller (ViewModel) на `true` пишет welcome-arrival timestamp в
     * `groupRejoinAt[gid]` для banner-разделителя. Owner-path всегда
     * возвращает `false` (создание свежей группы — не rejoin).
     */
    fun onGroupCreated(
        store: GroupStore,
        groupIdHex: String,
        memberHashesHex: List<String>,
        myDestHashHex: String,
        pendingNames: ArrayDeque<String>,
        previousMembership: Boolean,
    ): Boolean {
        val gid = groupIdHex.lowercase()
        val me = myDestHashHex.lowercase()
        val others = memberHashesHex
            .map { it.lowercase() }
            .filter { it != me }
        return if (others.isEmpty()) {
            pendingNames.removeFirstOrNull()?.let { store.setName(gid, it) }
            store.setRole(gid, GroupRole.Owner)
            false
        } else {
            store.setRole(gid, GroupRole.Member)
            others.forEach { store.addKnownMember(gid, it) }
            previousMembership
        }
    }

    /**
     * `NodeEvent::GroupMemberAdded` reducer (owner-side эмит после успешного
     * `add_member`+fan-out, или receiver-side через `GroupCommitApplied`).
     * Self-фильтр enforce: hard-fail (см. invariant в doc-комменте).
     */
    fun onGroupMemberAdded(
        store: GroupStore,
        groupIdHex: String,
        memberDestHashHex: String,
        myDestHashHex: String,
    ) {
        val gid = groupIdHex.lowercase()
        val member = memberDestHashHex.lowercase()
        require(member != myDestHashHex.lowercase()) {
            "GroupMemberAdded must not include self (group=$gid)"
        }
        store.addKnownMember(gid, member)
    }

    /**
     * `NodeEvent::GroupMemberInviteFailed` (pending-invite TTL=1h истёк).
     * Side-effect: НЕ трогает store — failed-invitee ещё не был в knownMembers
     * (kp_resp не пришёл). Возвращает `member_source_hash`, чтобы caller
     * добавил его в `state.groupMemberInviteFailed` (UI per-friend chip).
     */
    fun onGroupMemberInviteFailed(
        groupIdHex: String,
        memberSourceHashHex: String,
    ): Pair<String, String> = groupIdHex.lowercase() to memberSourceHashHex.lowercase()

    /**
     * `NodeEvent::GroupMemberRemoved` (F8 S1) — owner-side эмит после
     * `remove_member` + Commit fan-out. Сторонние члены (welcomed) получают
     * это через `GroupCommitApplied` (epoch advanced) и diff — но в F8 S1
     * receiver-side событие НЕ эмитится: текущий редьюсер обрабатывает
     * только owner self-эмит. Side-effect: `removeKnownMember(member)`.
     * Hard-fail self-protection: я не могу быть в knownMembers, и UI
     * gate'у нельзя удалить себя через эту арку (для self → LeaveGroup).
     */
    fun onGroupMemberRemoved(
        store: GroupStore,
        groupIdHex: String,
        memberDestHashHex: String,
        myDestHashHex: String,
    ) {
        val gid = groupIdHex.lowercase()
        val member = memberDestHashHex.lowercase()
        require(member != myDestHashHex.lowercase()) {
            "GroupMemberRemoved must not target self (group=$gid)"
        }
        store.removeKnownMember(gid, member)
    }

    /**
     * `NodeEvent::GroupLeft` (F8 S2) — self leaving. Side-effect:
     * `store.forget(gid)`. Дальнейшая чистка (state.groups/groupMessages) —
     * на caller'е (он также triggers nav-back).
     */
    fun onGroupLeft(store: GroupStore, groupIdHex: String) {
        store.forget(groupIdHex.lowercase())
    }
}
