package org.min.android

/**
 * GROUP-ROLES S7: чистая UI-сторона матрицы прав.
 * Решает ТОЛЬКО какие affordances показать — авторитетная проверка
 * остаётся в Rust `roles::can` + `apply_role_change` (fail-closed). Поэтому
 * лёгкая over-permissiveness здесь безопасна: запрещённое действие Rust
 * молча отклонит (no event), UI просто не должен предлагать заведомо
 * бессмысленное.
 *
 * Иерархия (SimpleX rule): действие над членом применимо лишь к роли ≤ роли
 * актора; Owner недемоутим; Admin оперирует только Member'ами для promote/
 * demote, но может кикнуть и Member, и Admin (target ≤ Admin).
 */
object GroupPerms {

    /**
     * Роли, в которые [self] вправе перевести [target] (пусто ⇒ не показывать
     * меню смены роли). Текущая роль target из списка исключена.
     * - Owner: Admin/Member. `GROUP-OWNERSHIP-CONTINUITY` U-CO4: не Owner —
     *   `GroupRole` не различает криптографического владельца от со-владельца
     *   (оба читаются `GroupRole.Owner`), а дарить Owner вправе только
     *   первый; без такого сигнала на FFI-границе UI фейл-close'ится, не
     *   предлагая действие, которое Rust всё равно отклонит
     *   (`OwnerGrantRequiresBindingOwner`/`CoOwnerCapReached`).
     * - Admin: только Member → Admin (target<Admin, не до Owner).
     * - Member: ничего.
     */
    fun allowedRoleTargets(self: GroupRole, target: GroupRole): List<GroupRole> = when (self) {
        GroupRole.Owner ->
            listOf(GroupRole.Admin, GroupRole.Member).filter { it != target }
        GroupRole.Admin ->
            if (target == GroupRole.Member) listOf(GroupRole.Admin) else emptyList()
        GroupRole.Member -> emptyList()
    }

    /**
     * Может ли [self] кикнуть [target]. Owner — любого кроме Owner; Admin —
     * любого кроме Owner (target ≤ Admin); Member — никого. Self-кик отсекает
     * вызывающий UI (target ≠ свой dest).
     */
    fun canKick(self: GroupRole, target: GroupRole): Boolean = when (self) {
        GroupRole.Owner -> target != GroupRole.Owner
        GroupRole.Admin -> target != GroupRole.Owner
        GroupRole.Member -> false
    }

    /**
     * Вправе ли [self] приглашать в группу с данной [open]-политикой.
     * Owner — всегда; Admin — только если [hasCertificate]:
     * `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` M2 авторизует Add/Welcome
     * owner-подписанным сертификатом в MLS-листе admin'а, а не локальной
     * записью роли — admin, повышенный, но ещё без своего сертификата
     * (например ждущий owner-подтверждения по U2), сегодня получил бы
     * отказ Rust'а (`InviteCertMissing`) молча, если бы кнопка была
     * показана. Member — только в open-группе (closed ⇒ ✗), сертификат
     * членам не нужен.
     */
    fun canInvite(self: GroupRole, open: Boolean, hasCertificate: Boolean): Boolean = when (self) {
        GroupRole.Owner -> true
        GroupRole.Admin -> hasCertificate
        GroupRole.Member -> open
    }
}
