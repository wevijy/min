//! Pure-logic билдер исходящего LXMF DataPacket'а.
//!
//! Извлечён из `min-cli::send` (там логика осталась — CLI работает one-shot
//! через `TcpAnnounceClient`). В `node_loop` тот же helper вызывается из
//! `handle_send_command` (Stage-4 Phase 3a).

use min_crypto::encrypt as identity_encrypt;
use min_identity::{PrivateIdentity, PublicIdentity, ADDRESS_LEN, TRUNCATED_HASH_LEN};
use min_packet::{compute_packet_hash, mtu, DataPacket, CONTEXT_NONE};
use thiserror::Error;
use tracing::warn;

#[derive(Debug, Error)]
pub enum SenderError {
    /// Собранный wire-буфер оказался короче, чем требуется
    /// `compute_packet_hash` — индикатор внутреннего бага кодировщика.
    #[error("compute_packet_hash failed: wire-buffer too short")]
    ShortBuffer,
    /// Пакет не влезает в размерный бюджет (`min_packet::mtu`). До `PKT-F12`
    /// этот исход возвращался как [`SenderError::ShortBuffer`] — единственная
    /// ошибка, которая у сборщика была; лог утверждал ровно противоположное
    /// тому, что случилось.
    #[error("packet {len} B exceeds MTU budget {max} B")]
    Oversize { len: usize, max: usize },
    /// `PKT-F21`: сохранённый шифротекст крупнее того, что вообще могло уехать
    /// одним пакетом ⇒ первая отправка везла его Resource'ом, и повтор обязан
    /// сделать то же. Отдельно от [`SenderError::Oversize`] намеренно: тот
    /// говорит «пакет перерос MTU» (обычное сообщение у гейта — уже перерос и
    /// это штатно), а этот — «путь выбран неверно».
    #[error("retry frame {len} B belongs to the Resource path (single-packet cap {max} B)")]
    RetryFrameBelongsToResource { len: usize, max: usize },
}

impl From<mtu::OversizeError> for SenderError {
    fn from(e: mtu::OversizeError) -> Self {
        SenderError::Oversize {
            len: e.len,
            max: e.max,
        }
    }
}

/// Собрать wire + packet_hash, **уронив** отправку при превышении бюджета.
/// Для путей, у которых превышение уже есть штатный исход (крупное вложение →
/// Resource-over-Link).
fn pack_checked(packet: &DataPacket) -> Result<(Vec<u8>, [u8; TRUNCATED_HASH_LEN]), SenderError> {
    let wire = packet.to_bytes_checked()?;
    let hash = compute_packet_hash(&wire).ok_or(SenderError::ShortBuffer)?;
    Ok((wire, hash))
}

/// Собрать wire + packet_hash, **зафиксировав** превышение бюджета в логе.
///
/// Почему не ошибка. Бюджет замерен, а не выведен: под SINGLE-конвертом на
/// текст остаётся ≈248 байт (`opportunistic_text_budget_is_measured`), под
/// MLS-over-Link — ≈141 (`ratchet_session::secure_path_overhead_is_measured`).
/// Уронить отправку на этой границе значит отказать пользователю в обычном
/// сообщении на пару абзацев — цена заведомо выше, чем у лишнего BLE-фрагмента
/// (на TCP/UDP её нет вовсе: там пакет крупнее 500 Б проходит целиком).
/// Поэтому здесь превышение становится ВИДИМЫМ, а решение «резать текст
/// Resource'ом либо поднять MTU» остаётся за протоколом, не за сборщиком.
fn pack_observed(
    packet: &DataPacket,
    path: &'static str,
) -> Result<(Vec<u8>, [u8; TRUNCATED_HASH_LEN]), SenderError> {
    let wire = packet.to_bytes();
    if let Err(e) = mtu::ensure_relayable(&wire) {
        warn!(
            path,
            len = e.len,
            budget = e.max,
            "PKT-F12: исходящий пакет за размерным бюджетом — переживёт TCP/UDP, \
             но на BLE стоит лишних фрагментов"
        );
    }
    let hash = compute_packet_hash(&wire).ok_or(SenderError::ShortBuffer)?;
    Ok((wire, hash))
}

/// Собрать зашифрованный LXMF DataPacket. Возвращает `(wire_bytes, packet_hash)`:
/// `wire_bytes` пишем в outbox + broadcast'им в transport, `packet_hash`
/// прокидываем в `proof_index` для будущего PROOF-matching'а.
///
/// Title пока игнорируется (`min_lxmf::build` не принимает title) — параметр
/// зарезервирован для совместимости с FFI API.
// 8 арг (ttl_secs E2 + reply_quote R2): wire-builder, конвенция как
// node.rs handler/resume-fns. RORO-struct = лишний churn 6 call-сайтов.
#[allow(clippy::too_many_arguments)]
pub fn build_lxmf_datapacket(
    me: &PrivateIdentity,
    recipient_pub: &PublicIdentity,
    dest_hash: [u8; ADDRESS_LEN],
    _title: &[u8],
    content: &[u8],
    timestamp: f64,
    ttl_secs: Option<u32>,
    reply_quote: Option<&str>,
) -> Result<(Vec<u8>, [u8; TRUNCATED_HASH_LEN]), SenderError> {
    // MSGR-EPHEMERAL E2 + MSGR-REPLY R2: ttl_secs и reply-цитата едут
    // в LXMF wire `fields[0xFD]` (получатель → inbox.expires_at_ms /
    // reply_quote). Оба None ⇒ байт-идентично прежнему build()
    // (regression-safe, golden empty_fields).
    let lxmf_bytes =
        min_lxmf::build_with_fields(me, dest_hash, timestamp, content, ttl_secs, reply_quote);
    let envelope = identity_encrypt(recipient_pub, &lxmf_bytes);
    let packet = DataPacket::new(dest_hash, envelope, CONTEXT_NONE);
    pack_observed(&packet, "lxmf-1-1")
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

/// Как [`build_lxmf_datapacket`], но с LXMF reserved attach-полями
/// (`min_lxmf::build_with_attachments`: `image`→`fields[0x06]`,
/// `files`→`fields[0x05]`). `Err(SenderError::Oversize)` если результирующий
/// wire не переживёт релей (`min_packet::mtu::ORIGINATOR_WIRE_MAX`): caller
/// обязан эмитить честный Failed либо уйти на Resource — НЕ молча слать
/// битый/обрезанный пакет.
#[allow(clippy::too_many_arguments)]
pub fn build_lxmf_datapacket_with_attachments(
    me: &PrivateIdentity,
    recipient_pub: &PublicIdentity,
    dest_hash: [u8; ADDRESS_LEN],
    content: &[u8],
    timestamp: f64,
    ttl_secs: Option<u32>,
    reply_quote: Option<&str>,
    image: Option<(&str, &[u8])>,
    files: &[(String, Vec<u8>)],
) -> Result<(Vec<u8>, [u8; TRUNCATED_HASH_LEN]), SenderError> {
    let lxmf_bytes = min_lxmf::build_with_attachments(
        me,
        dest_hash,
        timestamp,
        content,
        ttl_secs,
        reply_quote,
        image,
        files,
    );
    let envelope = identity_encrypt(recipient_pub, &lxmf_bytes);
    let packet = DataPacket::new(dest_hash, envelope, CONTEXT_NONE);
    // Честная граница: большое вложение требует Resource-over-Link
    // (протокол доказан 2-node e2e; node_loop-wiring = carry). Порог теперь
    // выведен (475 = MTU − IFAC − transport_id), а не литерал 440: прежнее
    // число было на 35 Б консервативнее нужного и не пересчитывалось с 16→24.
    pack_checked(&packet)
}

/// MSGR-CHANNEL C-S1: построить один fan-out channel-post DataPacket.
/// Тонкая обёртка над [`min_lxmf::build_channel_post`] + Layer-3 шифрование
/// к получателю. Caller (`roster_post` в min-ffi) делает по одному
/// call'у на каждого member ≠ owner; `roster_id_hex` едет в LXMF
/// `fields[0xFD]["min:channel"]` (получатель резолвит roster + валидирует
/// source == owner в C-S2). Отдельный builder (а не extension существующих)
/// — channel-post в первом слайсе НЕ совмещается с attach (carry).
pub fn build_lxmf_channel_datapacket(
    me: &PrivateIdentity,
    recipient_pub: &PublicIdentity,
    dest_hash: [u8; ADDRESS_LEN],
    content: &[u8],
    timestamp: f64,
    roster_id_hex: &str,
) -> Result<(Vec<u8>, [u8; TRUNCATED_HASH_LEN]), SenderError> {
    let lxmf_bytes = min_lxmf::build_channel_post(me, dest_hash, timestamp, content, roster_id_hex);
    let envelope = identity_encrypt(recipient_pub, &lxmf_bytes);
    let packet = DataPacket::new(dest_hash, envelope, CONTEXT_NONE);
    pack_observed(&packet, "lxmf-channel-post")
}

/// MSGR-EDITDEL B4: построить edit-meta-msg DataPacket к получателю.
/// Тонкая обёртка над [`min_lxmf::build_edit_message`] + Layer-3 шифрование.
pub fn build_lxmf_edit_datapacket(
    me: &PrivateIdentity,
    recipient_pub: &PublicIdentity,
    dest_hash: [u8; ADDRESS_LEN],
    timestamp: f64,
    target_ts: f64,
    new_content: &str,
) -> Result<(Vec<u8>, [u8; TRUNCATED_HASH_LEN]), SenderError> {
    let lxmf_bytes = min_lxmf::build_edit_message(me, dest_hash, timestamp, target_ts, new_content);
    let envelope = identity_encrypt(recipient_pub, &lxmf_bytes);
    let packet = DataPacket::new(dest_hash, envelope, CONTEXT_NONE);
    pack_observed(&packet, "lxmf-edit")
}

/// MSGR-EDITDEL B4: построить delete-meta-msg DataPacket к получателю.
pub fn build_lxmf_delete_datapacket(
    me: &PrivateIdentity,
    recipient_pub: &PublicIdentity,
    dest_hash: [u8; ADDRESS_LEN],
    timestamp: f64,
    target_ts: f64,
) -> Result<(Vec<u8>, [u8; TRUNCATED_HASH_LEN]), SenderError> {
    let lxmf_bytes = min_lxmf::build_delete_message(me, dest_hash, timestamp, target_ts);
    let envelope = identity_encrypt(recipient_pub, &lxmf_bytes);
    let packet = DataPacket::new(dest_hash, envelope, CONTEXT_NONE);
    pack_observed(&packet, "lxmf-delete")
}

/// GROUP-leave-wire S2: построить roster-leave meta-msg к owner'у roster'а R.
/// Тонкая обёртка над [`min_lxmf::build_roster_leave`] + Layer-3 шифрование.
pub fn build_lxmf_roster_leave_datapacket(
    me: &PrivateIdentity,
    recipient_pub: &PublicIdentity,
    owner_hash: [u8; ADDRESS_LEN],
    timestamp: f64,
    roster_id_hex: &str,
) -> Result<(Vec<u8>, [u8; TRUNCATED_HASH_LEN]), SenderError> {
    let lxmf_bytes = min_lxmf::build_roster_leave(me, owner_hash, timestamp, roster_id_hex);
    let envelope = identity_encrypt(recipient_pub, &lxmf_bytes);
    let packet = DataPacket::new(owner_hash, envelope, CONTEXT_NONE);
    pack_observed(&packet, "lxmf-roster-leave")
}

/// GROUP-remove-wire S2: построить roster-remove meta-msg к исключённому
/// member'у. Тонкая обёртка над [`min_lxmf::build_roster_remove`] + Layer-3.
pub fn build_lxmf_roster_remove_datapacket(
    me: &PrivateIdentity,
    recipient_pub: &PublicIdentity,
    member_hash: [u8; ADDRESS_LEN],
    timestamp: f64,
    roster_id_hex: &str,
    member_identity_hex: &str,
) -> Result<(Vec<u8>, [u8; TRUNCATED_HASH_LEN]), SenderError> {
    let lxmf_bytes = min_lxmf::build_roster_remove(
        me,
        member_hash,
        timestamp,
        roster_id_hex,
        member_identity_hex,
    );
    let envelope = identity_encrypt(recipient_pub, &lxmf_bytes);
    let packet = DataPacket::new(member_hash, envelope, CONTEXT_NONE);
    pack_observed(&packet, "lxmf-roster-remove")
}

/// Обернуть УЖЕ готовые LXMF wire-байты (оригинальная подпись отправителя
/// сохранена) в зашифрованный DataPacket для propagation-доставки получателю
/// (Шаг 4.5 Phase 2b-3). В отличие от [`build_lxmf_datapacket`] НЕ строит и
/// НЕ переподписывает LXMF — propagation-нода не владеет ключом отправителя;
/// шифрует Layer-3 к ключу получателя поверх неизменных байт.
pub fn build_datapacket_from_raw_lxmf(
    recipient_pub: &PublicIdentity,
    dest_hash: [u8; ADDRESS_LEN],
    lxmf_wire: &[u8],
) -> Result<(Vec<u8>, [u8; TRUNCATED_HASH_LEN]), SenderError> {
    let envelope = identity_encrypt(recipient_pub, lxmf_wire);
    let packet = DataPacket::new(dest_hash, envelope, CONTEXT_NONE);
    pack_observed(&packet, "lxmf-propagation-delivery")
}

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
/// [`pack_observed`] сознательно пренебрегает на прямом пути. Замер `PKT-F21`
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
    use min_identity::Destination;

    /// `PKT-F21`: жёсткий сборщик отвергает ровно то, что первая отправка
    /// увезла бы Resource'ом, — и не трогает обычное сообщение.
    ///
    /// Вторая половина теста важнее первой. Наивная версия правки сравнивала
    /// кадр с бюджетом `mtu` и роняла на нём НОРМАЛЬНОЕ сообщение у гейта: его
    /// wire = 501 Б при бюджете 475, превышение штатное и осознанное
    /// (`pack_observed`). Отвергать надо «ехало Resource'ом», а не «крупнее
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

    #[test]
    fn build_then_parse_then_decrypt_roundtrip() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let (wire, packet_hash) = build_lxmf_datapacket(
            &alice,
            &bob.public(),
            bob_dest.hash,
            b"",
            b"hello bob",
            1.0,
            None,
            None,
        )
        .unwrap();

        // packet_hash детерминирован относительно собственного wire.
        assert_eq!(compute_packet_hash(&wire).unwrap(), packet_hash);

        // Получатель сможет распарсить и расшифровать.
        let parsed = DataPacket::from_bytes(&wire).expect("from_bytes");
        assert_eq!(parsed.target, min_packet::DataTarget::Single(bob_dest.hash));
        let plaintext = min_crypto::decrypt(&bob, &parsed.encrypted_token).unwrap();
        let lxmf = min_lxmf::parse(&plaintext).unwrap();
        assert_eq!(lxmf.content, b"hello bob");
        // source_hash = delivery-dest отправителя (python-LXMF compat), не identity-hash.
        assert_eq!(
            lxmf.source_hash,
            Destination::single_input(&alice.public(), "lxmf", &["delivery"])
                .unwrap()
                .hash,
        );
        min_lxmf::verify(&lxmf, &alice.public(), &plaintext).unwrap();
    }

    /// `PKT-F12`. Бюджет opportunistic-пути, замеренный сборщиком, а не
    /// выведенный формулой: накладные пакета ровно 100 Б
    /// ([`mtu::HEADER_MINSIZE_SINGLE`] плюс [`mtu::SINGLE_ENVELOPE_OVERHEAD`]),
    /// пустое тело LXMF — 127 Б, значит на текст остаётся 248 байт.
    ///
    /// Это и есть цена, из-за которой [`pack_observed`] логирует, а не роняет:
    /// мессенджер, отказывающий в сообщении на 250 символов, сломан заметнее,
    /// чем сеть, шлющая лишний BLE-фрагмент.
    #[test]
    fn opportunistic_text_budget_is_measured() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let build = |text: &[u8]| {
            build_lxmf_datapacket(
                &alice,
                &bob.public(),
                bob_dest.hash,
                b"",
                text,
                1.0,
                None,
                None,
            )
            .unwrap()
            .0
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
        assert_eq!(text_max, 248);
        assert_eq!(build(&vec![b'x'; text_max]).len(), mtu::ORIGINATOR_WIRE_MAX);
        assert!(mtu::ensure_relayable(&build(&vec![b'x'; text_max])).is_ok());
        assert!(mtu::ensure_relayable(&build(&vec![b'x'; text_max + 1])).is_err());

        // Но сборщик всё равно отдаёт пакет: превышение — запись в логе.
        assert!(!build(&vec![b'x'; 1000]).is_empty());
    }

    /// Тот же бюджет на пути вложений — там превышение УРОНИТЬ можно, потому
    /// что у caller'а есть куда уйти (Resource-over-Link), и он этим уже
    /// пользуется. Заодно фиксируется, что теперь это `Oversize`, а не
    /// `ShortBuffer`: прежняя ошибка называла длинный пакет коротким.
    #[test]
    fn attachment_builder_fails_honestly_at_the_relay_safe_budget() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let build = |img_len: usize| {
            build_lxmf_datapacket_with_attachments(
                &alice,
                &bob.public(),
                bob_dest.hash,
                b"",
                1.0,
                None,
                None,
                Some(("png", &vec![0xABu8; img_len])),
                &[],
            )
        };

        // Подбираем последнюю длину вложения, укладывающуюся в бюджет:
        // msgpack даёт негладкий шаг, поэтому граница ищется, а не считается.
        let mut last_ok = None;
        for n in 200..360 {
            match build(n) {
                Ok((wire, _)) => {
                    assert!(wire.len() <= mtu::ORIGINATOR_WIRE_MAX);
                    last_ok = Some(n);
                }
                Err(SenderError::Oversize { len, max }) => {
                    assert_eq!(max, mtu::ORIGINATOR_WIRE_MAX);
                    assert!(len > max);
                    assert!(last_ok.is_some(), "граница не найдена в диапазоне");
                    return;
                }
                Err(e) => panic!("неожиданная ошибка: {e}"),
            }
        }
        panic!("вложение 360 Б всё ещё влезает — бюджет разъехался");
    }

    #[test]
    fn raw_lxmf_wrap_preserves_original_sender_signature() {
        // Alice подписала; propagation-нода (НЕ владеет ключом Alice) лишь
        // оборачивает готовые байты для Bob. Bob расшифровывает и verify
        // обязан пройти против ALICE (подпись не сломана пересылкой).
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let raw = min_lxmf::build(&alice, bob_dest.hash, 1.0, b"via propagation");

        let (wire, packet_hash) =
            build_datapacket_from_raw_lxmf(&bob.public(), bob_dest.hash, &raw).unwrap();
        assert_eq!(compute_packet_hash(&wire).unwrap(), packet_hash);

        let parsed = DataPacket::from_bytes(&wire).expect("from_bytes");
        let plaintext = min_crypto::decrypt(&bob, &parsed.encrypted_token).unwrap();
        assert_eq!(plaintext, raw, "байты LXMF неизменны при пересылке");
        let lxmf = min_lxmf::parse(&plaintext).unwrap();
        assert_eq!(lxmf.content, b"via propagation");
        // source_hash = delivery-dest отправителя (python-LXMF compat), не identity-hash.
        assert_eq!(
            lxmf.source_hash,
            Destination::single_input(&alice.public(), "lxmf", &["delivery"])
                .unwrap()
                .hash,
        );
        min_lxmf::verify(&lxmf, &alice.public(), &plaintext).unwrap();
    }

    #[test]
    fn distinct_recipients_produce_distinct_hashes() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let charlie = PrivateIdentity::generate();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let charlie_dest =
            Destination::single_input(&charlie.public(), "lxmf", &["delivery"]).unwrap();

        let (_, h_bob) = build_lxmf_datapacket(
            &alice,
            &bob.public(),
            bob_dest.hash,
            b"",
            b"x",
            1.0,
            None,
            None,
        )
        .unwrap();
        let (_, h_charlie) = build_lxmf_datapacket(
            &alice,
            &charlie.public(),
            charlie_dest.hash,
            b"",
            b"x",
            1.0,
            None,
            None,
        )
        .unwrap();
        assert_ne!(h_bob, h_charlie);
    }
}
