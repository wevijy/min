// SPDX-License-Identifier: Apache-2.0
//! `WELCOME-ANCHOR-LEAF0-ASSUMPTION`: замер посылки, а НЕ её починка.
//!
//! Since `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` no production check relies on
//! leaf 0: the joiner takes the owner from the owner binding and requires the
//! Welcome signer to be that owner. The measurements below stay as a record of
//! openmls 0.8.1 leaf ordering; the paragraph that follows describes the check
//! as it was.
//!
//! `min-node/src/group_session.rs` проверял «owner, подписавший якорь
//! Welcome'а, = создатель группы», беря
//! `Session::other_members_credentials().into_iter().next()` и полагаясь на
//! то, что создатель занимает leaf 0 и потому идёт в списке первым. Проверка
//! fail-closed: не сошлось — Welcome дропается.
//!
//! Тесты ниже фиксируют ИЗМЕРЕННОЕ поведение openmls 0.8.1 по обе стороны
//! этой посылки. Починки здесь нет намеренно: честный признак создателя не
//! выводится из позиции листа (см. вывод в конце файла), а явный accessor к
//! leaf 0 сделал бы проверку на вид строже, не сделав строже, — и закрыл бы
//! строку бэклога, не закрыв дыру.
//!
//! **Личности строятся `from_min_identity`, как в проде.** Через
//! `Identity::new(label)` замер получается ЛОЖНЫЙ: там содержимое credential'а
//! — это label, а `credential_pubkey()` — свежий Ed25519-ключ, они не
//! совпадают, self-фильтр `other_members_credentials` не срабатывает, и член
//! видит в списке САМ СЕБЯ. В проде `from_min_identity` кладёт в credential
//! ровно `sign_pub_bytes()`, то есть то же, что возвращает
//! `credential_pubkey()`, и фильтр работает.

use min_identity::PrivateIdentity;
use min_ratchet::{Identity, Session};

/// Пока создатель в группе, посылка ВЕРНА — это контрольная рука. Без неё
/// «проверка не работает никогда» было бы неотличимо от «перестаёт работать
/// после удаления создателя».
#[test]
fn creator_is_first_while_they_are_still_in_the_group() {
    let alice_priv = PrivateIdentity::generate();
    let bob_priv = PrivateIdentity::generate();
    let alice_cred = alice_priv.public().sign_pub_bytes().to_vec();

    let alice = Identity::from_min_identity(&alice_priv).unwrap();
    let bob_id = Identity::from_min_identity(&bob_priv).unwrap();
    let bob_kp = bob_id.keypackage().unwrap();

    let mut a = Session::create_group(alice).unwrap();
    let add_b = a.add_member(&bob_kp).unwrap();
    let b = Session::join_from_welcome(bob_id, &add_b.welcome).unwrap();

    assert_eq!(
        b.other_members_credentials()[0],
        alice_cred,
        "вступивший обязан видеть создателя первым, пока тот в группе"
    );
}

/// А вот и дыра. Создателя удалили, лист 0 освободился, и первым в списке
/// оказывается РЯДОВОЙ ЧЛЕН.
///
/// Цена: проверка, которая должна доказывать «якорь подписан создателем»,
/// после этого доказывает «якорь подписан тем, кто занял младший лист».
/// То есть обычный участник получает возможность анкорить Welcome'ы и быть
/// принятым новичками за владельца.
#[test]
fn after_the_creator_is_removed_the_first_credential_is_an_ordinary_member() {
    let alice_priv = PrivateIdentity::generate();
    let bob_priv = PrivateIdentity::generate();
    let carol_priv = PrivateIdentity::generate();
    let dave_priv = PrivateIdentity::generate();

    let alice_cred = alice_priv.public().sign_pub_bytes().to_vec();
    let bob_cred = bob_priv.public().sign_pub_bytes().to_vec();

    let alice = Identity::from_min_identity(&alice_priv).unwrap();
    let bob_id = Identity::from_min_identity(&bob_priv).unwrap();
    let carol_id = Identity::from_min_identity(&carol_priv).unwrap();
    let dave_id = Identity::from_min_identity(&dave_priv).unwrap();

    let bob_kp = bob_id.keypackage().unwrap();
    let carol_kp = carol_id.keypackage().unwrap();
    let dave_kp = dave_id.keypackage().unwrap();

    // create(A) → add(B) → add(C)
    let mut a = Session::create_group(alice).unwrap();
    let add_b = a.add_member(&bob_kp).unwrap();
    let mut b = Session::join_from_welcome(bob_id, &add_b.welcome).unwrap();
    let add_c = a.add_member(&carol_kp).unwrap();
    b.apply_commit(&add_c.commit).unwrap();
    let mut c = Session::join_from_welcome(carol_id, &add_c.welcome).unwrap();

    // remove(A) → add(D)
    let rm = b.remove_member_by_identity(&alice_cred).unwrap();
    c.apply_commit(&rm).unwrap();
    let add_d = b.add_member(&dave_kp).unwrap();
    c.apply_commit(&add_d.commit).unwrap();
    let d = Session::join_from_welcome(dave_id, &add_d.welcome).unwrap();

    let first = &d.other_members_credentials()[0];
    assert_ne!(
        first, &alice_cred,
        "создателя в группе больше нет — первым он быть не может"
    );
    assert_eq!(
        first, &bob_cred,
        "первым идёт занявший младший лист рядовой член: ИЗМЕРЕНО, что \
         `other_members_credentials().next()` перестаёт означать «создатель», \
         как только создателя удалили"
    );
}
