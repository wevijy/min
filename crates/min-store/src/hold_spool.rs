// SPDX-License-Identifier: Apache-2.0
//! `A5-HOLD-NOT-DURABLE-ACROSS-RESTART` — долговечное зеркало придержанных
//! очередей (миграция 0027).
//!
//! Две очереди узла держат то, что отправить или разобрать пока нечем:
//!
//! * **исходящая** (`blocked_sends`) — пир известен по слим-визитке, но
//!   PQ-бандла нет, а `min_crypto::pair_envelope::seal` солит HKDF настоящим хешем
//!   адресата ⇒ отправленное сейчас он физически не откроет;
//! * **входящая** (`HeldInbound`) — отправителя нечем проверить, его
//!   `lxmf_source_hash` выводится из полной identity, которой у нас ещё нет.
//!
//! Обе жили только в ОЗУ, и рестарт уносил их, не пройдя ни через один
//! счётчик потери. Здесь — только хранилище; сроки годности, потолки и
//! порядок разбора остаются в `min-node`, где они уже покрыты тестами. Это
//! ЗЕРКАЛО, а не замена: рабочее множество по-прежнему в ОЗУ.
//!
//! Тела запечатываются `seal_col`: в исходящей лежат групповые сообщения и
//! приглашения, во входящей — расшифрованный LXMF. При locked-Store запись и
//! чтение честно дают `Err(Locked)`, а не кладут открытый текст.
//!
//! Порядок восстанавливается по `id`, а не по времени: две отправки одной
//! миллисекунды обязаны сохранить очерёдность — Welcome должен разбираться
//! раньше сообщения, которое им открывается.

use min_identity::ADDRESS_LEN;
use rusqlite::params;

use crate::{cells, Result, Store};

/// Придержанное одного пира: адрес, очередь в порядке постановки и отметка
/// ПЕРВОЙ записи по стенным часам.
///
/// Отметка возвращается вместе с очередью не для отчёта: сроки годности обеих
/// очередей отмеряются от `Instant`, которого после рестарта не существует.
/// Без неё восстановленная очередь получила бы полный срок заново
/// (`HeldInbound`) либо не получила бы его вовсе (`blocked_sends`, где TTL
/// живёт в отдельной карте отметок) — то есть «пережила рестарт» стало бы
/// неотличимо от «живёт вечно, если узел перезапускают чаще TTL».
///
/// Берём отметку ПЕРВОЙ записи по той же причине, по какой её берёт
/// `HeldInbound::since`: иначе поток от одного отправителя продлевал бы слот
/// сам себе.
#[derive(Debug, Clone)]
pub struct SpooledQueue {
    pub peer: [u8; ADDRESS_LEN],
    pub wires: Vec<Vec<u8>>,
    pub since_ms: i64,
}

/// Собрать очереди из плоской выборки, сохраняя порядок `id`.
///
/// Группируем в Rust, а не `GROUP BY` в SQL: агрегат склеил бы BLOB'ы, а нам
/// нужны отдельные записи, и порядок внутри пира — часть контракта.
fn group_rows(rows: Vec<([u8; ADDRESS_LEN], Vec<u8>, i64)>) -> Vec<SpooledQueue> {
    let mut out: Vec<SpooledQueue> = Vec::new();
    for (peer, wire, ts) in rows {
        match out.iter_mut().find(|q| q.peer == peer) {
            Some(q) => q.wires.push(wire),
            None => out.push(SpooledQueue {
                peer,
                wires: vec![wire],
                since_ms: ts,
            }),
        }
    }
    out
}

/// Прочитать `[u8; ADDRESS_LEN]` из BLOB-колонки.
///
/// Строку не той ширины ПРОПУСКАЕМ, а не падаем: спул — зеркало, и битая
/// запись не должна мешать узлу подняться. Ширину держит тип, а не литерал в
/// SQL, — см. шапку `0027_hold_spools.sql`.
fn addr_from_blob(blob: Vec<u8>) -> Option<[u8; ADDRESS_LEN]> {
    <[u8; ADDRESS_LEN]>::try_from(blob.as_slice()).ok()
}

impl Store {
    /// Записать исходящую отправку, придержанную до привязки `dest_hash`.
    pub fn blocked_send_push(
        &self,
        dest_hash: &[u8; ADDRESS_LEN],
        wire: &[u8],
        now_ms: i64,
    ) -> Result<()> {
        let sealed = self.seal_col(cells::BLOCKED_SEND_WIRE, wire)?;
        self.conn.execute(
            "INSERT INTO blocked_sends_spool (dest_hash, wire, queued_at) VALUES (?1, ?2, ?3)",
            params![dest_hash.as_slice(), sealed, now_ms],
        )?;
        Ok(())
    }

    /// Все придержанные исходящие, сгруппированные по пиру. Для подъёма цикла.
    pub fn blocked_send_load_all(&self) -> Result<Vec<SpooledQueue>> {
        let mut stmt = self.conn.prepare(
            "SELECT dest_hash, wire, queued_at FROM blocked_sends_spool ORDER BY id ASC",
        )?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut out = Vec::with_capacity(rows.len());
        for (addr, sealed, ts) in rows {
            let Some(addr) = addr_from_blob(addr) else {
                continue;
            };
            let (wire, _legacy) = self.open_col(cells::BLOCKED_SEND_WIRE, &sealed)?;
            out.push((addr, wire, ts));
        }
        Ok(group_rows(out))
    }

    /// Снять очередь пира — на выпуске, на протухании и на потере пути.
    /// Возвращает число удалённых записей.
    pub fn blocked_send_clear_peer(&self, dest_hash: &[u8; ADDRESS_LEN]) -> Result<usize> {
        Ok(self.conn.execute(
            "DELETE FROM blocked_sends_spool WHERE dest_hash = ?1",
            params![dest_hash.as_slice()],
        )?)
    }

    /// Оставить в зеркале пира ПЕРВЫЕ `keep` записей по `id`, остальные снять.
    ///
    /// Нужно ровно на подъёме: очередь из зеркала может не влезть в потолок, и
    /// тогда в ОЗУ ложится её начало. Снимать очередь целиком нельзя — уцелевшие
    /// обратно НЕ пишутся, и долговечность терялась бы именно у тех очередей,
    /// ради которых зеркало и заведено. Дописывать уцелевших заново тоже
    /// нельзя: `*_push` ставит отметку `now_ms`, то есть обнуляет возраст, и
    /// усечённая очередь получала бы полный срок годности заново — тот самый
    /// исход, против которого перенос отметки и сделан.
    ///
    /// `keep = 0` снимает всё; это штатный случай «пир не влез по числу
    /// адресатов», а не вырожденный.
    pub fn blocked_send_trim_peer(
        &self,
        dest_hash: &[u8; ADDRESS_LEN],
        keep: usize,
    ) -> Result<usize> {
        Ok(self.conn.execute(
            "DELETE FROM blocked_sends_spool \
             WHERE dest_hash = ?1 AND id NOT IN ( \
                 SELECT id FROM blocked_sends_spool WHERE dest_hash = ?1 \
                 ORDER BY id ASC LIMIT ?2)",
            params![dest_hash.as_slice(), keep as i64],
        )?)
    }

    /// Сколько исходящих придержано всего. Наблюдаемость и тесты.
    pub fn blocked_send_count(&self) -> Result<u64> {
        // COUNT(*) is never negative; rusqlite 0.40 reads no u64 directly.
        let count: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM blocked_sends_spool", [], |r| r.get(0))?;
        Ok(count as u64)
    }

    /// Записать входящее, придержанное до привязки `sender`.
    pub fn held_inbound_push(
        &self,
        sender: &[u8; ADDRESS_LEN],
        wire: &[u8],
        now_ms: i64,
    ) -> Result<()> {
        let sealed = self.seal_col(cells::HELD_INBOUND_WIRE, wire)?;
        self.conn.execute(
            "INSERT INTO held_inbound_spool (sender, wire, held_at) VALUES (?1, ?2, ?3)",
            params![sender.as_slice(), sealed, now_ms],
        )?;
        Ok(())
    }

    /// Все придержанные входящие, сгруппированные по отправителю.
    pub fn held_inbound_load_all(&self) -> Result<Vec<SpooledQueue>> {
        let mut stmt = self
            .conn
            .prepare("SELECT sender, wire, held_at FROM held_inbound_spool ORDER BY id ASC")?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut out = Vec::with_capacity(rows.len());
        for (addr, sealed, ts) in rows {
            let Some(addr) = addr_from_blob(addr) else {
                continue;
            };
            let (wire, _legacy) = self.open_col(cells::HELD_INBOUND_WIRE, &sealed)?;
            out.push((addr, wire, ts));
        }
        Ok(group_rows(out))
    }

    /// Снять придержанное входящее от отправителя — на разборе и на протухании.
    pub fn held_inbound_clear_sender(&self, sender: &[u8; ADDRESS_LEN]) -> Result<usize> {
        Ok(self.conn.execute(
            "DELETE FROM held_inbound_spool WHERE sender = ?1",
            params![sender.as_slice()],
        )?)
    }

    /// То же для входящей очереди — см. [`Store::blocked_send_trim_peer`].
    ///
    /// Уцелевшее у входящей — тоже ПРЕФИКС: `HeldInbound::restore` на первой
    /// не влезшей записи останавливается, а не перескакивает её. Иначе
    /// оставленное было бы подмножеством, а не началом, и удалять по `id`
    /// стало бы нечего.
    pub fn held_inbound_trim_sender(
        &self,
        sender: &[u8; ADDRESS_LEN],
        keep: usize,
    ) -> Result<usize> {
        Ok(self.conn.execute(
            "DELETE FROM held_inbound_spool \
             WHERE sender = ?1 AND id NOT IN ( \
                 SELECT id FROM held_inbound_spool WHERE sender = ?1 \
                 ORDER BY id ASC LIMIT ?2)",
            params![sender.as_slice(), keep as i64],
        )?)
    }

    /// Сколько входящих придержано всего.
    pub fn held_inbound_count(&self) -> Result<u64> {
        // COUNT(*) is never negative; rusqlite 0.40 reads no u64 directly.
        let count: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM held_inbound_spool", [], |r| r.get(0))?;
        Ok(count as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Store {
        Store::open(":memory:", None).unwrap()
    }

    fn addr(b: u8) -> [u8; ADDRESS_LEN] {
        [b; ADDRESS_LEN]
    }

    /// Порядок внутри пира — часть контракта: Welcome обязан разбираться
    /// раньше сообщения, которое им открывается. Тела намеренно разной длины
    /// и разного содержания: одинаковые не отличили бы перестановку от
    /// сохранения порядка.
    #[test]
    fn queue_comes_back_in_the_order_it_went_in() {
        let s = store();
        let peer = addr(1);
        for i in 0..4u8 {
            s.blocked_send_push(&peer, &vec![i; (i as usize) + 1], 1_000 + i as i64)
                .unwrap();
        }
        let loaded = s.blocked_send_load_all();
        let loaded = loaded.unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(
            loaded[0].wires,
            vec![vec![0u8; 1], vec![1u8; 2], vec![2u8; 3], vec![3u8; 4]]
        );
        assert_eq!(
            loaded[0].since_ms, 1_000,
            "отметка обязана быть ПЕРВОЙ записи: иначе поток от одного пира \
             продлевал бы себе срок годности сам"
        );
    }

    /// Снятие адресное. Контрольный пир обязателен: `DELETE` без `WHERE` в
    /// тесте на одного пира выглядел бы точно так же.
    #[test]
    fn clearing_one_peer_leaves_the_other_alone() {
        let s = store();
        s.blocked_send_push(&addr(1), b"a", 1).unwrap();
        s.blocked_send_push(&addr(2), b"b", 2).unwrap();
        assert_eq!(s.blocked_send_clear_peer(&addr(1)).unwrap(), 1);
        let left = s.blocked_send_load_all().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].peer, addr(2));
        assert_eq!(s.blocked_send_count().unwrap(), 1);
    }

    /// Две очереди — две таблицы, и это проверяется, а не подразумевается:
    /// одна таблица с колонкой-признаком дала бы ровно тот же API, но снятие
    /// по пиру задевало бы чужую очередь.
    #[test]
    fn the_two_queues_do_not_share_a_table() {
        let s = store();
        let peer = addr(7);
        s.blocked_send_push(&peer, b"out", 1).unwrap();
        s.held_inbound_push(&peer, b"in", 2).unwrap();
        s.blocked_send_clear_peer(&peer).unwrap();
        assert_eq!(s.blocked_send_count().unwrap(), 0);
        assert_eq!(
            s.held_inbound_count().unwrap(),
            1,
            "снятие исходящей очереди убрало входящую — очереди делят таблицу"
        );
        let held = s.held_inbound_load_all().unwrap();
        assert_eq!(held[0].wires, vec![b"in".to_vec()]);
    }

    /// Частичный приём на подъёме: в ОЗУ легло начало очереди, и в зеркале
    /// обязано остаться ровно оно — с ИСХОДНЫМИ отметками времени. Проверяем
    /// и то, и другое: снятие «всего пира» дало бы ноль строк, а перезапись
    /// уцелевших — свежие отметки, и оба исхода выглядели бы как успех, если
    /// смотреть только на число строк.
    #[test]
    fn trimming_keeps_the_first_rows_with_their_original_marks() {
        let s = store();
        let peer = addr(5);
        for i in 0..6u8 {
            s.blocked_send_push(&peer, &[i], 100 + i as i64).unwrap();
        }
        assert_eq!(s.blocked_send_trim_peer(&peer, 2).unwrap(), 4);
        let left = s.blocked_send_load_all().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].wires, vec![vec![0u8], vec![1u8]]);
        assert_eq!(
            left[0].since_ms, 100,
            "отметка уцелевшей записи обязана быть ИСХОДНОЙ: свежая означала бы \
             перезапись, а с ней — полный срок годности заново"
        );
    }

    /// `keep = 0` — штатный случай «пир не влез по числу адресатов», а
    /// контрольный пир показывает, что снятие осталось адресным.
    #[test]
    fn trimming_to_zero_clears_only_that_peer() {
        let s = store();
        s.blocked_send_push(&addr(1), b"a", 1).unwrap();
        s.blocked_send_push(&addr(1), b"b", 2).unwrap();
        s.held_inbound_push(&addr(1), b"in", 3).unwrap();
        s.blocked_send_push(&addr(2), b"c", 4).unwrap();
        assert_eq!(s.blocked_send_trim_peer(&addr(1), 0).unwrap(), 2);
        assert_eq!(s.blocked_send_count().unwrap(), 1);
        assert_eq!(
            s.held_inbound_count().unwrap(),
            1,
            "усечение исходящей задело входящую"
        );
    }

    /// Усечение до числа, которого и так нет, не трогает ничего: подъём зовёт
    /// его только при `got < want`, но опечатка в этом условии не должна
    /// стоить очереди.
    #[test]
    fn trimming_above_the_queue_length_is_a_no_op() {
        let s = store();
        let peer = addr(4);
        s.held_inbound_push(&peer, b"x", 1).unwrap();
        s.held_inbound_push(&peer, b"y", 2).unwrap();
        assert_eq!(s.held_inbound_trim_sender(&peer, 8).unwrap(), 0);
        assert_eq!(s.held_inbound_count().unwrap(), 2);
    }

    /// Битую по ширине запись пропускаем, а не падаем: зеркало не должно
    /// мешать узлу подняться. Ширину держит тип, а не литерал в SQL.
    #[test]
    fn a_row_of_the_wrong_width_is_skipped_not_fatal() {
        let s = store();
        s.blocked_send_push(&addr(3), b"good", 1).unwrap();
        let sealed = s.seal_col(crate::cells::BLOCKED_SEND_WIRE, b"bad").unwrap();
        s.conn
            .execute(
                "INSERT INTO blocked_sends_spool (dest_hash, wire, queued_at) VALUES (?1, ?2, ?3)",
                params![&[9u8; 8][..], sealed, 2],
            )
            .unwrap();
        let loaded = s.blocked_send_load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].peer, addr(3));
    }
}
