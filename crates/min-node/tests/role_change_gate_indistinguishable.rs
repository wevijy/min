//! `ROLE-CHANGE-FANOUT-NO-RESYNC`: **почему лечение не помещается в
//! `apply_commit_for_group`** — снято прибором, а не выведено чтением.
//!
//! Запись оценивала лечение в «~15-25 строк — приложить таблицу ролей к
//! commit'у либо переиспользовать очередь `outstanding_fanouts`». Вторая
//! половина оценки опровергается здесь: очередь повторов меняет НАДЁЖНОСТЬ
//! доставки, а не ЗНАНИЕ получателя, и в сцене, где `role_change` потерян,
//! получателю нечем отличить законного Admin'а от форжа.
//!
//! Замер сводит две сцены дерева к одному входу гейта:
//!   * `role_change_fanout_resync` — Кэрол получает commit **законного**
//!     Admin'а Боба, чьё повышение она пропустила;
//!   * `group_commit_authz::member_forged_add_commit_rejected` — Боб
//!     получает commit **рядового** члена Кэрол, скрафченный без права.
//!
//! В обеих `effective_role` актора = `Member`, `openness` = `Closed`, и
//! обе несут Add-предложение ⇒ `can(Member, Invite, Closed)` = false в
//! обеих. Политика, живущая внутри `apply_commit_for_group`, принять одну и
//! отвергнуть другую не может **по построению**: у неё нет различающего
//! входа. Значит лечение обязано доставить Кэрол недостающее знание
//! (роль, заверенную владельцем), то есть тронуть провод.
//!
//! Контроль, без которого числа читать нельзя: сам Боб на своём узле видит
//! себя `Admin` — состояние узлов действительно расходится, и предмет
//! замера не «роль не выставилась вообще».
//!
//! ⚠️ **Рука краснеет, когда строку вылечат** — и это её работа: как только
//! роль Боба доедет до Кэрол, входы перестанут совпадать. Правя её под
//! лечение, поменяйте и ожидание, и этот докблок.
//!
//! ⚠️ **Прогноз выше проверен лечением 2026-09-02 и НЕ сбылся — это замер, а
//! не оговорка.** Приёмная половина `ROLE-CHANGE-FANOUT-NO-RESYNC`
//! (отложенные commit'ы в `group_session.rs`) легла, а эта рука осталась
//! зелёной 1/1. Причина названа: сцена здесь роль до Кэрол не довозит вовсе,
//! поэтому её входы по-прежнему совпадают, и лечению приёмной стороны краснеть
//! не от чего. Рука сработает как трипвайр на ОТПРАВЛЯЮЩЕЙ половине — когда
//! появится ретрай fan-out'а `min:role_change`, — а не на любом лечении
//! строки. Прогноз «краснеет при лечении» был слишком широк: он не различал
//! две половины дефекта.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::group_session::GroupRegistry;
use min_node::roles::Role;

const T0: i64 = 1_000;

fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&who.public(), "lxmf", &["delivery"])
        .expect("lxmf delivery destination")
        .hash
}

#[test]
fn a_legitimate_admin_and_a_forging_member_look_identical_to_the_gate() {
    let alice = PrivateIdentity::generate(); // owner
    let bob = PrivateIdentity::generate(); // повышается до Admin
    let carol = PrivateIdentity::generate(); // пропускает повышение
    let alice_dest = lxmf_dest(&alice);
    let bob_dest = lxmf_dest(&bob);
    let carol_dest = lxmf_dest(&carol);

    let mut alice_store = min_store::Store::open_in_memory().expect("store a");
    let mut bob_store = min_store::Store::open_in_memory().expect("store b");
    let mut carol_store = min_store::Store::open_in_memory().expect("store c");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();
    let mut carol_reg = GroupRegistry::new();

    let gid = alice_reg
        .create_group(&alice, &[bob_dest, carol_dest], &mut alice_store, T0)
        .expect("create_group");

    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice_dest, T0)
        .expect("bob kp_req");
    let add_bob = alice_reg
        .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
        .expect("add bob")
        .expect("pending Боба");
    bob_reg
        .handle_welcome(
            &bob,
            &add_bob.welcome_bytes,
            Some(alice_dest),
            &mut bob_store,
        )
        .expect("bob join");

    let carol_kp = carol_reg
        .handle_kp_request(&carol, alice_dest, T0)
        .expect("carol kp_req");
    let add_carol = alice_reg
        .handle_kp_response(carol_dest, &carol_kp, &mut alice_store)
        .expect("add carol")
        .expect("pending Кэрол");
    bob_reg
        .apply_commit_for_group(
            &bob,
            &add_carol.commit_bytes,
            &alice_dest,
            &alice.public().hash(),
            &mut bob_store,
        )
        .expect("bob applies add-carol")
        .expect("commit применён");
    carol_reg
        .handle_welcome(
            &carol,
            &add_carol.welcome_bytes,
            Some(alice_dest),
            &mut carol_store,
        )
        .expect("carol join");

    // Алиса повышает Боба; Кэрол этого не получает (fan-out одноразовый).
    for (reg, store) in [
        (&mut alice_reg, &mut alice_store),
        (&mut bob_reg, &mut bob_store),
    ] {
        reg.apply_role_change(
            &gid,
            &alice_dest,
            &alice.public().hash(),
            &bob_dest,
            Role::Admin.to_u8(),
            /* ts = */ 100.0,
            store,
        )
        .expect("role_change принят");
    }

    // Справка об исполнении: состояние узлов действительно разошлось.
    assert_eq!(
        bob_reg.role_of(&gid, &bob_dest),
        Some(Role::Admin),
        "контроль: повышение на узле самого Боба состоялось",
    );

    let carol_sees_the_new_admin = carol_reg.role_of(&gid, &bob_dest);
    let bob_sees_a_plain_member = bob_reg.role_of(&gid, &carol_dest);

    assert_eq!(
        carol_sees_the_new_admin,
        Some(Role::Member),
        "сцена A: законный Admin выглядит для Кэрол рядовым членом",
    );
    assert_eq!(
        carol_sees_the_new_admin, bob_sees_a_plain_member,
        "вход гейта в обеих сценах ОДИН И ТОТ ЖЕ ⇒ локальная политика их не \
         различает; лечение обязано довезти знание, а не переписать матрицу",
    );
    // Вторая половина входа: обе сцены на `Closed`, где Member инвайтить не
    // вправе. Совпади только роль, а не openness — вывод бы не стоял.
    assert_eq!(
        (carol_reg.openness_of(&gid), bob_reg.openness_of(&gid)),
        (
            Some(min_node::roles::Openness::Closed),
            Some(min_node::roles::Openness::Closed)
        ),
        "openness обеих сцен совпадает",
    );
}
