// SPDX-License-Identifier: Apache-2.0
//! Wire of the secure path (MLS over Link) and its size gates.
//!
//! The classic single-packet builders lived here until TASK-170 step 6д: a
//! single packet now goes only under a pair (`pair_send::seal_for_peer`,
//! `plans/pq-pair-envelope.md` §8).

use min_packet::{mtu, DataPacket};
use thiserror::Error;
use tracing::warn;

#[derive(Debug, Error)]
pub enum SenderError {
    /// `PKT-F21`: сохранённый шифротекст крупнее того, что вообще могло уехать
    /// одним пакетом ⇒ первая отправка везла его Resource'ом, и повтор обязан
    /// сделать то же: «путь выбран неверно», а не «пакет перерос MTU»
    /// (обычное сообщение у гейта уже перерос, и это штатно).
    #[error("retry frame {len} B belongs to the Resource path (single-packet cap {max} B)")]
    RetryFrameBelongsToResource { len: usize, max: usize },
}

/// Потолок ТЕЛА LXMF на secure-пути (MLS-over-Link), при котором отправка
/// падает честным `Failed` вместо тихого opportunistic-фолбэка.
///
/// Это гейт **вложения**, а не MTU, и имя теперь это говорит. Прежнее
/// (`OPPORTUNISTIC_LXMF_MAX`) врало дважды: путь не opportunistic, а secure, и
/// сравнивалось с ним не то же, что на третьем call-сайте — там литерал мерил
/// весь wire, здесь открытый LXMF, а это разные величины (на opportunistic-пути
/// они расходятся на 100 Б, на secure — на 206). Константа переименована, а не
/// «обновлена», чтобы компилятор привёл ко всем сайтам: старое имя пережило
/// миграцию `ADDRESS_LEN` 16 → 24 именно потому, что бампалось на месте.
///
/// Число оставлено прежним намеренно. По MTU здесь влезает 268 Б тела
/// (`mtu::LINK_MDU` − замеренные 146 Б MLS), то есть ≈141 байт текста —
/// опустить гейт до этой границы значит отказывать в обычных сообщениях;
/// расхождение зафиксировано тестом `secure_path_overhead_is_measured`.
///
/// **`PKT-F12-mtu-policy`: это больше НЕ порог отказа, а точка ветвления
/// транспорта.** Превышение уводит тело в Resource поверх того же
/// secure-Link'а (тем же MLS-шифротекстом, криптокласс не понижается).
/// Отказ живёт дальше — на потолке `min_resource::consts::MAX_EFFICIENT_SIZE`.
pub const SECURE_BODY_LXMF_MAX: usize = 440;

/// Собрать wire ratchet-пакета (MLS-over-Link): `seal_link` → `DataPacket`
/// к `link_id` → байты.
///
/// Три call-сайта в `node_loop` повторяли эти две строки дословно; сведены в
/// одну функцию не ради краткости, а чтобы у secure-пути — сегодня основного —
/// была ОДНА точка, где размер пакета вообще кто-то смотрит. До `PKT-F12` её
/// не было ни одной, и накладные в 206 Б (Link-заголовок 19 + seal 42 + MLS
/// ≈145) не попадались на глаза нигде.
pub fn build_ratchet_datapacket(
    plain: &[u8],
    link_id: &[u8; 16],
    dir: u8,
    wrapper_flags: u8,
    link_key: &[u8; 64],
) -> Vec<u8> {
    let wrapped = min_crypto::seal_link(link_key, link_id, dir, wrapper_flags, plain);
    let packet = DataPacket::new_for_link(*link_id, wrapped, min_packet::CONTEXT_RATCHET);
    let wire = packet.to_bytes();
    if let Err(e) = mtu::ensure_relayable(&wire) {
        warn!(
            body = plain.len(),
            len = e.len,
            budget = e.max,
            "PKT-F12: secure-пакет за размерным бюджетом (накладные MLS-over-Link ≈206 Б)"
        );
    }
    wire
}

/// `PKT-F21`: потолок СОХРАНЁННОГО шифротекста, который ещё мог уехать одним
/// Link-пакетом.
///
/// Зеркало [`SECURE_BODY_LXMF_MAX`] на другой стороне шифрования. Первая
/// отправка выбирает транспорт по ОТКРЫТОМУ LXMF-wire (`PKT-F12-mtu-policy`:
/// больше гейта — Resource поверх того же secure-Link'а), а повтору из
/// delivery-тика достаётся уже шифротекст, и открытого тела у него нет — оно
/// лежит в sealed-колонке, ради работы при запертом DEK этот путь и существует.
/// Поэтому граница переводится через замеренные накладные MLS, а не угадывается.
///
/// Запаса тут нет намеренно: кадр выше потолка НЕ МОГ быть отправлен одним
/// пакетом в первый раз, кадр на потолке или ниже — был. Граница точная, и
/// слабое место у неё ровно одно — если накладные MLS уедут, тест
/// `secure_path_overhead_is_measured` упадёт раньше, чем это станет видно на
/// проводе.
pub const SECURE_RETRY_FRAME_MAX: usize =
    SECURE_BODY_LXMF_MAX + crate::ratchet_session::MLS_APP_OVERHEAD_MAX;

/// `PKT-F21`: тот же сбор, что [`build_ratchet_datapacket`], но кадр, который
/// первая отправка увела бы в Resource, — **отказ**, а не запись в логе.
///
/// Нужен ровно одному читателю — повторному пути delivery-тика. Разница с
/// прямой отправкой принципиальная: там выбор транспорта ещё впереди, здесь он
/// уже сделан, и пустить то же тело одним Link-пакетом значит отменить его
/// молча.
///
/// Наблюдаемая цена такого повтора — не «лишние фрагменты», которыми
/// [`build_ratchet_datapacket`] сознательно пренебрегает на прямом пути. Замер `PKT-F21`
/// (`attachment_e2e`, вложение 200 КБ): кадр 200 358 Б уходил в `broadcast`, и
/// через 4 мс рвались ОБА loopback-TCP соединения — вместе с ними умирала
/// идущая Resource-передача этого же сообщения. Снаружи это читалось как
/// «первая передача встала на нуле».
///
/// Порог — [`SECURE_RETRY_FRAME_MAX`], а не бюджет `mtu`: обычное сообщение у
/// гейта даёт 501 Б своего wire при бюджете 475 и обязано повторяться как
/// прежде. Отвергать надо не «крупнее MTU», а «ехало Resource'ом» — разница
/// между ними в три порядка.
pub fn build_ratchet_datapacket_checked(
    plain: &[u8],
    link_id: &[u8; 16],
    dir: u8,
    wrapper_flags: u8,
    link_key: &[u8; 64],
) -> Result<Vec<u8>, SenderError> {
    if plain.len() > SECURE_RETRY_FRAME_MAX {
        return Err(SenderError::RetryFrameBelongsToResource {
            len: plain.len(),
            max: SECURE_RETRY_FRAME_MAX,
        });
    }
    Ok(build_ratchet_datapacket(
        plain,
        link_id,
        dir,
        wrapper_flags,
        link_key,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::{Destination, PrivateIdentity};

    /// `PKT-F21`: жёсткий сборщик отвергает ровно то, что первая отправка
    /// увезла бы Resource'ом, — и не трогает обычное сообщение.
    ///
    /// Вторая половина теста важнее первой. Наивная версия правки сравнивала
    /// кадр с бюджетом `mtu` и роняла на нём НОРМАЛЬНОЕ сообщение у гейта: его
    /// wire = 501 Б при бюджете 475, превышение штатное и осознанное
    /// (`build_ratchet_datapacket`). Отвергать надо «ехало Resource'ом», а не «крупнее
    /// MTU» — между этими двумя порогами три порядка величины.
    #[test]
    fn the_checked_builder_refuses_exactly_what_resource_would_have_carried() {
        let link_id = [0x3Cu8; 16];
        let key = [0xA5u8; 64];

        // Кадр на самой границе: тело у гейта плюс потолок накладных MLS.
        let at_cap = vec![0x11u8; SECURE_RETRY_FRAME_MAX];
        let soft = build_ratchet_datapacket(&at_cap, &link_id, 0, 0, &key);
        let hard = build_ratchet_datapacket_checked(&at_cap, &link_id, 0, 0, &key)
            .expect("кадр, который уже уезжал одним пакетом, обязан повториться так же");
        // Побайтно сравнивать нечего — `seal_link` берёт случайный nonce;
        // совпадать обязана ФОРМА: тот же заголовок и та же длина.
        assert_eq!(soft.len(), hard.len(), "две политики, один формат");
        assert_eq!(soft[..19], hard[..19], "заголовок Link-пакета тот же");
        assert!(
            mtu::ensure_relayable(&hard).is_err(),
            "и он ШТАТНО за бюджетом MTU — иначе тест не про то, про что кажется"
        );

        // Ровно тот класс тела, ради которого `PKT-F12-mtu-policy` завёл
        // Resource: одним Link-пакетом оно ехать не должно ни на какой попытке.
        let long = vec![0x22u8; 200_000];
        match build_ratchet_datapacket_checked(&long, &link_id, 0, 0, &key) {
            Err(SenderError::RetryFrameBelongsToResource { len, max }) => {
                assert_eq!(len, 200_000);
                assert_eq!(max, SECURE_RETRY_FRAME_MAX);
            }
            other => panic!("ожидался RetryFrameBelongsToResource, получено {other:?}"),
        }
        assert!(
            build_ratchet_datapacket_checked(
                &vec![0x22u8; SECURE_RETRY_FRAME_MAX + 1],
                &link_id,
                0,
                0,
                &key
            )
            .is_err(),
            "граница точная: один байт сверх потолка уже принадлежит Resource-пути"
        );
    }

    /// `PKT-F12`. Бюджет одиночного пакета под парой, замеренный сборкой, а
    /// не выведенный формулой: накладные пакета ровно
    /// [`mtu::HEADER_MINSIZE_SINGLE`] плюс [`mtu::SINGLE_ENVELOPE_OVERHEAD`]
    /// (конверт v3, TASK-170 §4), пустое тело LXMF — 127 Б, значит на текст
    /// остаётся 240 байт.
    #[test]
    fn single_packet_text_budget_is_measured() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let seed = [0x7E; min_crypto::pair_envelope::PAIR_SEED_LEN];

        let build = |text: &[u8]| {
            let lxmf = min_lxmf::build_with_fields(&alice, bob_dest.hash, 1.0, text, None, None);
            let token = min_crypto::pair_envelope::seal(&bob.public(), &seed, &lxmf);
            DataPacket::new(bob_dest.hash, token, min_packet::CONTEXT_NONE).to_bytes()
        };

        // Накладные пакета не зависят от длины текста.
        let empty_lxmf = min_lxmf::build_with_fields(&alice, bob_dest.hash, 1.0, b"", None, None);
        assert_eq!(empty_lxmf.len(), 127, "пустое LXMF-тело");
        assert_eq!(
            build(b"").len() - empty_lxmf.len(),
            mtu::HEADER_MINSIZE_SINGLE + mtu::SINGLE_ENVELOPE_OVERHEAD,
        );

        // Граница по тексту — там, где wire упирается в relay-safe бюджет.
        let text_max = mtu::ENCRYPTED_MDU - empty_lxmf.len();
        assert_eq!(text_max, 240);
        assert_eq!(build(&vec![b'x'; text_max]).len(), mtu::ORIGINATOR_WIRE_MAX);
        assert!(mtu::ensure_relayable(&build(&vec![b'x'; text_max])).is_ok());
        assert!(mtu::ensure_relayable(&build(&vec![b'x'; text_max + 1])).is_err());
    }
}
