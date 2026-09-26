// SPDX-License-Identifier: Apache-2.0
//! `ONBOARD-3` — вступление в открытый канал по подписанному инвайту.
//!
//! До этого модуля вступление было односторонним: `NodeApi::roster_accept`
//! писал roster в БД вступившего и на этом заканчивался
//! (`crates/min-ffi/src/lib.rs`), а фан-аут постов у владельца строится по
//! `roster_list_members` его СОБСТВЕННОЙ БД. Вступивший по ссылке в этом
//! списке не появлялся никогда, поэтому канал он видел, а постов не получал.
//!
//! Здесь — приёмная половина: владелец проверяет присланное доказательство и
//! заводит отправителя членом. Доказательство — подпись владельца, вырезанная
//! из invite-blob'а: сам blob возвращать незачем (владелец знает его
//! содержимое по своей же строке roster'а), а подделать подпись без его
//! приватного ключа нельзя. Открытый канал тем самым и остаётся открытым —
//! право вступить даёт обладание ссылкой, — но обладание проверяется.

use min_identity::{PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_store::roster::RosterRole;
use min_store::roster_invite;
use tracing::warn;

/// Применить входящий join-request у владельца roster'а.
///
/// Возвращает hybrid-identity заведённого члена, либо `None` — при любом
/// несовпадении. Молчаливый отказ (mirror forge-protection `rost_leave`):
/// атакующий не должен узнавать по реакции узла, существует ли roster и
/// сходится ли подпись.
///
/// `invite_sig` доезжает сюда только у **verified** сообщения: SEC-5
/// (`LxmfOutcome::from_parsed`) обнуляет поле у непроверенного отправителя,
/// иначе чужой подписью можно было бы заводить в канал третьих лиц.
pub fn apply_incoming_roster_join(
    store: &min_store::Store,
    me: &PrivateIdentity,
    source_hash: [u8; ADDRESS_LEN],
    roster_id_hex: &str,
    invite_sig: &[u8; min_lxmf::ROSTER_JOIN_SIG_LEN],
    now_ms: i64,
) -> Option<Vec<u8>> {
    let roster_id = parse_roster_id_hex(roster_id_hex)?;
    let row = match store.roster_get(&roster_id) {
        Ok(Some(r)) => r,
        Ok(None) => return None,
        Err(e) => {
            warn!(error = %e, "roster_get failed (rost_join drop)");
            return None;
        }
    };
    // Я-owner-R? Член, которому пришёл чужой join-request, ничего с ним
    // сделать не может: ростером распоряжается владелец. S8c: owner_identity
    // = 2016B hybrid, сверка по core-префиксу (mirror `rost_leave`).
    if row.owner_identity.get(..64) != Some(&me.public().to_bytes()[..]) {
        return None;
    }
    // Доказательство обладания ссылкой. Владелец выданный blob не хранит —
    // пересобирает подписанный payload из своей же строки и проверяет.
    if !roster_invite::verify_invite_sig(me, &row.name, row.policy, row.created_at_ms, invite_sig) {
        warn!(
            roster = %roster_id_hex,
            "rost_join: подпись инвайта не сошлась — drop",
        );
        return None;
    }
    // Кого заводить. `source_hash` — 16-байт адрес доставки, а фан-ауту нужен
    // полный публичный ключ: `roster_list_members` он адресует через
    // `from_hybrid_bytes`. Единственный локальный источник — снимок
    // path-table (`known_dest`), заполняемый announce'ом и PQ-бандлом.
    let known = match store.known_dest_get(source_hash) {
        Ok(Some(k)) => k,
        Ok(None) => {
            warn!(
                source = %hex::encode(source_hash),
                "rost_join: отправитель неизвестен path-снимку — drop",
            );
            return None;
        }
        Err(e) => {
            warn!(error = %e, "known_dest_get failed (rost_join drop)");
            return None;
        }
    };
    // ANNOUNCE-A2: core-only запись адресом НЕ является — `single_input` по
    // ней даёт хеш, на котором никто не слушает, и такой член молча получал
    // бы пустоту вместо постов. Fail-closed: не заводим.
    //
    // Отказ здесь не должен случаться на живом пути: `verified` у входящего
    // требует `is_pq_bound` (`handlers.rs`), а SEC-5 без `verified` обнуляет
    // подпись ещё до нас. Проверка стоит потому, что снимок и path-table —
    // два разных хранилища, и совпадение их состояний здесь не доказано.
    if !known.is_pq_bound() {
        warn!(
            source = %hex::encode(source_hash),
            "rost_join: отправитель известен только по слим-визитке — drop",
        );
        return None;
    }
    let joiner = match PublicIdentity::from_stored_bytes(&known.identity_pub) {
        Ok(p) => p,
        Err(e) => {
            warn!(error = %e, "rost_join: identity снимка невалидна — drop");
            return None;
        }
    };
    // Non-circular: заводим не «какой-то ключ пира», а ключ, чей
    // delivery-адрес совпадает с тем, с которого пришла просьба. Ровно этот
    // адрес фан-аут постов и пересчитает из сохранённой identity.
    if lxmf_dest_hash_of(&joiner) != Some(source_hash) {
        warn!(
            source = %hex::encode(source_hash),
            "rost_join: identity снимка не сводится к адресу отправителя — drop",
        );
        return None;
    }
    // Владелец, заблокировавший автора (D4-модерация), не должен получать его
    // обратно вступлением по той же ссылке.
    match store.roster_is_blocked(&roster_id, &joiner.sign_pub_bytes()) {
        Ok(true) => {
            warn!(
                roster = %roster_id_hex,
                "rost_join: автор заблокирован в этом roster'е — drop",
            );
            return None;
        }
        Ok(false) => {}
        Err(e) => {
            warn!(error = %e, "roster_is_blocked failed (rost_join drop)");
            return None;
        }
    }
    // Повторный join идемпотентен: `roster_add_member` — `INSERT OR IGNORE`.
    if let Err(e) =
        store.roster_add_member(&roster_id, &known.identity_pub, RosterRole::Member, now_ms)
    {
        warn!(error = %e, "roster_add_member failed (rost_join drop)");
        return None;
    }
    Some(known.identity_pub)
}

/// Hex → 16B roster_id. `None` = невалидный (drop, forward-compat).
fn parse_roster_id_hex(s: &str) -> Option<[u8; 16]> {
    let raw = hex::decode(s).ok()?;
    raw.try_into().ok()
}

/// LXMF delivery-адрес этой identity. `None` — если адрес не выводится
/// (core-only identity); правдоподобного мусора вместо адреса не отдаём.
fn lxmf_dest_hash_of(pub_id: &PublicIdentity) -> Option<[u8; ADDRESS_LEN]> {
    min_identity::Destination::single_input(pub_id, "lxmf", &["delivery"])
        .ok()
        .map(|d| d.hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_store::known_dest::KnownDest;
    use min_store::roster::RosterPolicy;
    use min_store::Store;

    const CREATED_AT_MS: i64 = 1_700_000_000_000;
    const NAME: &str = "открытый";

    fn owner() -> PrivateIdentity {
        PrivateIdentity::from_seeds([0x31; 32], [0x32; 32])
    }
    fn joiner() -> PrivateIdentity {
        PrivateIdentity::from_seeds([0x41; 32], [0x42; 32])
    }

    fn dest_of(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
        lxmf_dest_hash_of(&id.public()).expect("адрес выводится")
    }

    /// Сцена владельца: свой roster + запись о вступающем в снимке
    /// path-table. `slim = true` кладёт core-only визитку (ANNOUNCE-A5),
    /// `false` — полную hybrid-identity (после подтяжки PQ-бандла).
    fn owner_scene(slim: bool) -> (Store, [u8; 16], [u8; min_lxmf::ROSTER_JOIN_SIG_LEN]) {
        let store = Store::open_in_memory().unwrap();
        let o = owner();
        let rid = store
            .roster_create(
                &o.public_hybrid_bytes(),
                NAME,
                RosterPolicy::Channel,
                CREATED_AT_MS,
            )
            .unwrap();
        let j = joiner();
        let identity_pub = if slim {
            j.public().to_bytes().to_vec()
        } else {
            j.public_hybrid_bytes()
        };
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: dest_of(&j),
                identity_pub,
                next_hop: None,
                hops: 1,
                last_seen_ms: CREATED_AT_MS,
                prekey: None,
            })
            .unwrap();
        let sig = min_store::roster_invite::parse_invite(
            &min_store::roster_invite::sign_invite(&o, NAME, RosterPolicy::Channel, CREATED_AT_MS)
                .unwrap(),
        )
        .unwrap()
        .invite_sig;
        (store, rid, sig)
    }

    /// Позитивный контроль к обеим рукам ниже: на полной identity тот же
    /// вызов заводит члена. Без него «не завёл» не отличить от «не заводит
    /// никогда».
    #[test]
    fn bound_sender_with_a_valid_signature_is_added() {
        let (store, rid, sig) = owner_scene(false);
        let added = apply_incoming_roster_join(
            &store,
            &owner(),
            dest_of(&joiner()),
            &hex::encode(rid),
            &sig,
            CREATED_AT_MS,
        );
        assert_eq!(added, Some(joiner().public_hybrid_bytes()));
        assert_eq!(store.roster_list_members(&rid).unwrap().len(), 2);
    }

    /// ANNOUNCE-A2 fail-closed: по слим-визитке адрес не пересчитывается,
    /// значит фан-аут постов такого члена не достанет — заводить его значило
    /// бы показать владельцу участника, которому ничего не уходит.
    #[test]
    fn slim_only_sender_is_not_added() {
        let (store, rid, sig) = owner_scene(true);
        let added = apply_incoming_roster_join(
            &store,
            &owner(),
            dest_of(&joiner()),
            &hex::encode(rid),
            &sig,
            CREATED_AT_MS,
        );
        assert!(added.is_none());
        assert_eq!(
            store.roster_list_members(&rid).unwrap().len(),
            1,
            "в roster'е остался один владелец",
        );
    }

    /// Член, которому пришёл чужой join-request, ростером не распоряжается.
    /// Сцена: тот же roster, но в базе он лежит как присоединённый (`my_role
    /// = member`), а `me` — не владелец.
    #[test]
    fn non_owner_ignores_a_join_request() {
        let store = Store::open_in_memory().unwrap();
        let o = owner();
        let j = joiner();
        let rid = min_store::roster::derive_roster_id(&o.public_hybrid_bytes(), CREATED_AT_MS);
        store
            .roster_join(
                rid,
                &o.public_hybrid_bytes(),
                NAME,
                RosterPolicy::Channel,
                CREATED_AT_MS,
                CREATED_AT_MS,
            )
            .unwrap();
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: dest_of(&j),
                identity_pub: j.public_hybrid_bytes(),
                next_hop: None,
                hops: 1,
                last_seen_ms: CREATED_AT_MS,
                prekey: None,
            })
            .unwrap();
        let sig = min_store::roster_invite::parse_invite(
            &min_store::roster_invite::sign_invite(&o, NAME, RosterPolicy::Channel, CREATED_AT_MS)
                .unwrap(),
        )
        .unwrap()
        .invite_sig;
        // `me` = ещё один участник, не владелец.
        let bystander = PrivateIdentity::from_seeds([0x51; 32], [0x52; 32]);
        let added = apply_incoming_roster_join(
            &store,
            &bystander,
            dest_of(&j),
            &hex::encode(rid),
            &sig,
            CREATED_AT_MS,
        );
        assert!(added.is_none());
        assert_eq!(store.roster_list_members(&rid).unwrap().len(), 1);
    }

    /// Заблокированный автор не возвращается в канал по той же ссылке.
    #[test]
    fn blocked_author_is_not_re_admitted() {
        let (store, rid, sig) = owner_scene(false);
        store
            .roster_block_author(&rid, &joiner().public().sign_pub_bytes(), CREATED_AT_MS)
            .unwrap();
        let added = apply_incoming_roster_join(
            &store,
            &owner(),
            dest_of(&joiner()),
            &hex::encode(rid),
            &sig,
            CREATED_AT_MS,
        );
        assert!(added.is_none());
        assert_eq!(store.roster_list_members(&rid).unwrap().len(), 1);
    }

    /// Незнакомый roster — молчаливый отказ: атакующий не должен узнавать
    /// по реакции узла, подписан ли тот на канал.
    #[test]
    fn unknown_roster_is_ignored() {
        let (store, _rid, sig) = owner_scene(false);
        let added = apply_incoming_roster_join(
            &store,
            &owner(),
            dest_of(&joiner()),
            &hex::encode([0xEEu8; 16]),
            &sig,
            CREATED_AT_MS,
        );
        assert!(added.is_none());
    }
}
