//! `GROUP-ADMIN-REMOVE-NO-CRED-MAP`: удаление участника отказывает НЕ молча,
//! и вступивший больше не приходит в группу с полностью пустой картой
//! `dest_hash → credential`.
//!
//! Механизм: MLS удаляет по credential'у, UI знает только LXMF `dest_hash`,
//! мостом между ними служит `GroupEntry::dest_hash_map`. Заполнял её ровно
//! один сайт — `handle_kp_response`, то есть только тот, кто приглашал.
//! У вступившего по Welcome'у карта была пуста **по построению**, и любое
//! удаление упиралось в `Registry("not in group map (owner-only)")` —
//! строковую ошибку, которую обработчик команды печатал `warn!`'ом и молча
//! возвращался. Для пользователя это выглядело так: кнопка «удалить» нажата,
//! ничего не произошло, никто ничего не сказал.
//!
//! Здесь проверяются три вещи: пара владельца записывается и записывается
//! только когда она аутентифицирована; отказы различимы по варианту ошибки, а
//! не по тексту; владелец не удаляется даже теперь, когда его credential нам
//! известен.

use min_identity::{PrivateIdentity, ADDRESS_LEN};
use min_node::group_session::{GroupRegistry, GroupRegistryError};

/// Приглашающий создаёт группу и доводит приглашённого до Welcome'а.
fn issue_welcome(
    inviter: &PrivateIdentity,
    inviter_reg: &mut GroupRegistry,
    inviter_store: &mut min_store::Store,
    invitee: &PrivateIdentity,
    invitee_reg: &mut GroupRegistry,
) -> (Vec<u8>, Vec<u8>) {
    let invitee_source: [u8; ADDRESS_LEN] = invitee.public().hash();
    let gid = inviter_reg
        .create_group(inviter, &[invitee_source], inviter_store, 1_000)
        .expect("create_group");
    let kp = invitee_reg
        .handle_kp_request(invitee, inviter.public().hash(), 1_000)
        .expect("kp_req");
    let out = inviter_reg
        .handle_kp_response(invitee_source, &kp, inviter_store)
        .expect("kp_resp")
        .expect("Some(HandleKpRespOut)");
    (gid, out.welcome_bytes)
}

#[test]
fn anchored_welcome_records_the_owner_pair() {
    // Пара `(owner_dest → credential создателя)` — единственная, которую
    // вступающий может завести честно: credential приходит self-certifying
    // anchor'ом и тут же сверяется с leaf 0 дерева, а dest — это LXMF
    // source_hash, прошедший SEC-5 strip.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_dest: [u8; ADDRESS_LEN] = alice.public().hash();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let (gid, welcome) =
        issue_welcome(&alice, &mut alice_reg, &mut alice_store, &bob, &mut bob_reg);
    bob_reg
        .handle_welcome_from_creator(&bob, &welcome, &alice.public(), alice_dest, &mut bob_store)
        .expect("Боб вступает по anchored-Welcome'у");

    let cred = bob_reg
        .member_credential(&gid, &alice_dest)
        .expect("карта вступившего больше не пуста по построению");
    assert_eq!(
        cred,
        alice.public().sign_pub_bytes(),
        "записан обязан быть credential создателя, то есть его Ed25519-ключ"
    );
}

#[test]
fn unanchored_welcome_records_nothing() {
    // Контроль к предыдущему тесту и весь его смысл: пара пишется не потому,
    // что «dest откуда-то есть», а потому что credential проверен против
    // leaf 0. Нет anchor'а — нет проверки — нет записи. Иначе это была бы
    // ровно та подстановка «первый попавшийся hash из пакета», от которой
    // карта и должна защищать.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_dest: [u8; ADDRESS_LEN] = alice.public().hash();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let (gid, welcome) =
        issue_welcome(&alice, &mut alice_reg, &mut alice_store, &bob, &mut bob_reg);
    bob_reg
        .handle_welcome(&bob, &welcome, Some(alice_dest), &mut bob_store)
        .expect("вступление без anchor'а — legacy-путь");

    assert!(
        bob_reg.member_credential(&gid, &alice_dest).is_none(),
        "непроверенный credential в карту попадать не имеет права"
    );
}

#[test]
fn removing_someone_we_never_invited_names_the_reason() {
    // Главная жалоба строки: у вступившего нет ни одного credential'а рядовых
    // участников, и отказ обязан называть ИМЕННО это — разбором варианта, а не
    // текста. `Registry(String)` наверху неразличим от любой другой поломки, и
    // обработчик команды поэтому и печатал его в лог.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_dest: [u8; ADDRESS_LEN] = alice.public().hash();
    let carol_dest = [0x5c_u8; ADDRESS_LEN];
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let (gid, welcome) =
        issue_welcome(&alice, &mut alice_reg, &mut alice_store, &bob, &mut bob_reg);
    bob_reg
        .handle_welcome_from_creator(&bob, &welcome, &alice.public(), alice_dest, &mut bob_store)
        .expect("join");

    let err = bob_reg
        .remove_member(&bob, &gid, carol_dest, &mut bob_store)
        .expect_err("credential Кэрол нам неизвестен");
    assert!(
        matches!(err, GroupRegistryError::MemberCredentialUnknown { .. }),
        "отказ обязан быть типизирован, получено: {err:?}"
    );
}

#[test]
fn the_owner_cannot_be_removed_and_the_epoch_stays_put() {
    // Оборотная сторона записанной пары владельца. Собственной авторизации у
    // `remove_member` нет — она живёт у получателей commit'а
    // (`apply_commit_gated` + `can(Admin, Kick, Owner) = false`). Значит без
    // явного запрета инициатор провернул бы epoch у себя, все остальные его
    // Commit отвергли бы, и вместо удаления вышел бы тихий раскол группы.
    //
    // Проверяем не только отказ, но и то, что epoch НЕ сдвинулась: сам по себе
    // Err ничего не сказал бы о том, успела ли сессия измениться.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_dest: [u8; ADDRESS_LEN] = alice.public().hash();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let (gid, welcome) =
        issue_welcome(&alice, &mut alice_reg, &mut alice_store, &bob, &mut bob_reg);
    bob_reg
        .handle_welcome_from_creator(&bob, &welcome, &alice.public(), alice_dest, &mut bob_store)
        .expect("join");
    let epoch_before = bob_reg.session_mut(&gid).expect("сессия").current_epoch();

    let err = bob_reg
        .remove_member(&bob, &gid, alice_dest, &mut bob_store)
        .expect_err("владельца удалять нельзя");
    assert!(
        matches!(err, GroupRegistryError::MemberIsOwner { .. }),
        "получено: {err:?}"
    );
    assert_eq!(
        bob_reg.session_mut(&gid).expect("сессия").current_epoch(),
        epoch_before,
        "отказ обязан быть до всякой мутации — иначе это и есть раскол"
    );
    assert_eq!(bob_reg.group_count(), 1);
}

#[test]
fn the_inviter_can_still_remove_whom_they_invited() {
    // Регрессия на рабочий путь: приглашавший знает credential приглашённого
    // из `kp_resp`, и удаление обязано проходить целиком — с продвижением
    // epoch'и и с исчезновением пары из карты.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let (gid, _welcome) =
        issue_welcome(&alice, &mut alice_reg, &mut alice_store, &bob, &mut bob_reg);
    assert!(
        alice_reg.member_credential(&gid, &bob_dest).is_some(),
        "приглашавший знает credential приглашённого"
    );
    let epoch_before = alice_reg.session_mut(&gid).expect("сессия").current_epoch();

    alice_reg
        .remove_member(&alice, &gid, bob_dest, &mut alice_store)
        .expect("удаление приглашённого обязано проходить");

    assert!(
        alice_reg.member_credential(&gid, &bob_dest).is_none(),
        "удалённый уходит и из карты"
    );
    assert!(
        alice_reg.session_mut(&gid).expect("сессия").current_epoch() > epoch_before,
        "Remove-Commit обязан провернуть epoch"
    );
}

/// `GROUP-ROSTER-NEVER-REACHES-JOINERS`: вступивший узнаёт состав группы.
///
/// До этой правки `GroupMemberAdded` эмитился ровно из одного места и только
/// owner-side, поэтому у вступившего по Welcome'у состав навсегда оставался
/// `{пригласивший}`. Он не видел никого, кого не приглашал сам, — а значит и
/// удалить их не мог по построению. Именно это, а не сам отказ, было корнем
/// жалобы «админ не может удалить».
#[test]
fn a_joiner_learns_the_rest_of_the_group_from_announce_verified_keys() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut carol_store = min_store::Store::open_in_memory().expect("carol store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();
    let mut carol_reg = GroupRegistry::new();

    // Алиса зовёт Кэрол, затем Боба: к моменту Welcome'а Боба Кэрол уже в
    // дереве, но Боб её credential'а не знает ниоткуда.
    let carol_src: [u8; ADDRESS_LEN] = carol.public().hash();
    let gid = alice_reg
        .create_group(&alice, &[carol_src], &mut alice_store, 1_000)
        .expect("create_group");
    let carol_kp = carol_reg
        .handle_kp_request(&carol, alice.public().hash(), 1_000)
        .expect("kp_req");
    let carol_out = alice_reg
        .handle_kp_response(carol_src, &carol_kp, &mut alice_store)
        .expect("kp_resp")
        .expect("Some");
    carol_reg
        .handle_welcome(&carol, &carol_out.welcome_bytes, None, &mut carol_store)
        .expect("Кэрол вступает");

    let bob_src: [u8; ADDRESS_LEN] = bob.public().hash();
    alice_reg
        .register_pending_invite(&alice, &gid, bob_src, 2_000)
        .expect("pending invite");
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .expect("kp_req");
    let bob_out = alice_reg
        .handle_kp_response(bob_src, &bob_kp, &mut alice_store)
        .expect("kp_resp")
        .expect("Some");
    bob_reg
        .handle_welcome(&bob, &bob_out.welcome_bytes, None, &mut bob_store)
        .expect("Боб вступает");

    let carol_dest = [0xc0_u8; ADDRESS_LEN];
    assert!(
        bob_reg.member_credential(&gid, &carol_dest).is_none(),
        "сцена подразумевает незнание — иначе тест ни о чём"
    );

    // Пара приходит снаружи: `dest` ↔ Ed25519-ключ, которым подписан announce.
    let carol_cred = carol.public().sign_pub_bytes().to_vec();
    let learned = bob_reg
        .learn_member_credentials(&gid, &[(carol_dest, carol_cred.clone())], &mut bob_store)
        .expect("learn");
    assert_eq!(learned, vec![carol_dest], "новая пара обязана быть названа");
    assert_eq!(
        bob_reg.member_credential(&gid, &carol_dest),
        Some(carol_cred.as_slice()),
        "теперь вступивший видит того, кого не приглашал"
    );

    // Повтор той же пары — не новость, иначе UI рисовал бы «добавился» на
    // каждый чих.
    assert!(bob_reg
        .learn_member_credentials(&gid, &[(carol_dest, carol_cred)], &mut bob_store)
        .expect("learn повторно")
        .is_empty());
}

/// Карта обязана описывать ГРУППУ, а не то, что вызывающий сумел найти:
/// пара с credential'ом, которого нет в дереве, отбрасывается.
#[test]
fn a_credential_that_is_not_in_the_tree_never_enters_the_map() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let stranger = PrivateIdentity::generate();
    let alice_dest: [u8; ADDRESS_LEN] = alice.public().hash();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let (gid, welcome) =
        issue_welcome(&alice, &mut alice_reg, &mut alice_store, &bob, &mut bob_reg);
    bob_reg
        .handle_welcome_from_creator(&bob, &welcome, &alice.public(), alice_dest, &mut bob_store)
        .expect("join");

    let fake_dest = [0xee_u8; ADDRESS_LEN];
    let learned = bob_reg
        .learn_member_credentials(
            &gid,
            &[(fake_dest, stranger.public().sign_pub_bytes().to_vec())],
            &mut bob_store,
        )
        .expect("learn");
    assert!(learned.is_empty(), "чужой credential не должен приниматься");
    assert!(bob_reg.member_credential(&gid, &fake_dest).is_none());
}
