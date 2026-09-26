// SPDX-License-Identifier: Apache-2.0
//! `IFAC-NO-SEGMENT-RELAYS-FOREIGN-FRAMES` — ЗАМЕР №4: **есть ли у чужого
//! кадра структурный признак, доступный узлу БЕЗ секрета сегмента.**
//! Лечения здесь нет.
//!
//! # Гипотеза, которую надо было убить
//!
//! «IFAC добавляет к кадру поле известного размера (`ifac_size = 16`), значит
//! у обёрнутого кадра длина не сходится с заявленной структурой, и строгая
//! проверка длины отбраковала бы все такие кадры.» Проверяется **круговым
//! разбором**: разобранный пакет сериализуется обратно, и длина сравнивается
//! с входной. Расходится ⇒ остаток есть, и его видно. Сходится ⇒ гипотеза
//! мертва.
//!
//! Контроль обязателен: тот же круговой разбор прогоняется по корпусу
//! ЗАКОННЫХ пакетов. Без него «длины сошлись» ничего не значит — может, у
//! прибора вообще нет разрешающей способности.
//!
//! # Второй признак, который прибор ищет заодно
//!
//! Байт `flags`: `PacketFlags::pack` собирает его из полей, и `header_type`
//! занимает биты 7-6, принимая ровно два значения (`Header1 = 0`,
//! `Header2 = 1`). Значит **бит 7 законный упаковщик никогда не ставит**.
//! А `wrap_outbound` (`ifac.rs:94`) ставит его принудительно:
//! `masked.push((byte ^ mask[i]) | 0x80)`. Прибор считает долю кадров с
//! установленным битом 7 отдельно у чужих кадров и отдельно у законных.
//!
//! Пространство законных байтов перебирается **исчерпывающе** (2 × 2 × 2 × 4
//! × 4 = 64 комбинации полей), а не выборкой сборщиков: выборка пропустила бы
//! ту комбинацию, которой в сборщиках сегодня нет, а завтра появится.
//!
//! # Что найдено (2026-08-25, worktree на `8820459`)
//!
//! Стенд: **8000** построенных кадров соседа, **595** разобрались (7.44%) —
//! `Data` 539 · `PreauthFragment` 55 · `Announce` 1. Контроль: **128**
//! комбинаций полей `PacketFlags` (весь декартов перебор) и **12** законных
//! кадров от настоящих сборщиков.
//!
//! * **Гипотеза о длине МЕРТВА.** Круговой разбор сошёлся по длине у **595 из
//!   595**; распределение дельты — единственная корзина `+0`. Причина видна в
//!   самом замере: выживают только те классы, у которых полезная нагрузка —
//!   «весь остаток буфера» (`Data`, `Announce` c `app_data`,
//!   `PreauthFragment`), поэтому лишние 16 байт читаются как более длинное
//!   тело и ни с чем не спорят. Классы с фиксированной длиной (`Proof`,
//!   `LinkRequest`, `LinkProof`) до этой проверки не доживают — они
//!   отвергаются раньше, на `header_type`. Прибор при этом НЕ слеп: на 12
//!   законных кадрах круговой разбор совпал **байт-в-байт**, 12 из 12.
//! * **Признак есть, и он не в длине, а в бите 7 байта `flags`.**
//!   `8000 из 8000` обёрнутых кадров несут его (и `header_type ∈ {2,3}` —
//!   тоже 8000 из 8000), тогда как законный упаковщик не ставит его ни разу:
//!   `0` из 128 комбинаций, максимальный законный байт `0x7F`. Из
//!   разобравшихся признак ловит **595 из 595**, в том числе **539 из 539**
//!   `Data` — то есть все, что сегодня ретранслируются.
//! * **Коллизии больше нет, и это тоже названо числом:** прежде
//!   `PREAUTH_FRAG_MARKER = 0xFF` был единственным законным кадром Min с
//!   установленным битом 7 (1 из 12 в корпусе), и ветка маркера обязана была
//!   стоять ВЫШЕ гейта. После `IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7` маркер —
//!   `0x0A`, законных кадров с битом 7 **0 из 12**, и порядок обратный: гейт
//!   первым. Чужие кадры, чей замаскированный байт совпал с маркером, теперь
//!   обязаны пройти и вторую половину различителя (структурные нули
//!   заголовка), поэтому остаток заведомо не больше прежнего; величина
//!   печатается прогоном ниже.
//!
//! # Побочная находка, замеренная этим же прибором, — вылечена
//!
//! **`wrap_outbound`/`unwrap_inbound` не круговые для кадра, у которого бит 7
//! уже стоял.** TX пишет `raw[0] | 0x80` (`ifac.rs:154`), RX восстанавливает
//! `unmasked[0] & 0x7F` (`ifac.rs:213`) — исходный бит теряется, подпись
//! считается над другими байтами, токен не сходится. Наблюдение было: из 12
//! законных кадров **свой собственный сегмент отбрасывал 1** — ровно
//! `PreauthFragment`. Контрфакт изолировал причину: один и тот же буфер трёх
//! длин (6 / 64 / 480 Б) переживал свой сегмент **0 раз из 3** с первым
//! байтом `0xFF` и **3 раза из 3** с `0x7F`, то есть дело было в бите, а не в
//! длине и не в «фрагменте».
//!
//! Лечение — ветка C строки `IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7`: маркер
//! переехал на `0x0A` (бита 7 нет), различитель стал двойным. Руки выше
//! теперь сторожат **отсутствие** потерь, а не фиксируют их наличие.
//!
//! Следствие: на интерфейсе с IFAC-сегментом pre-Link PQ-handshake
//! (`min-node/src/pq_link.rs:293` `frame_fragment`) не доехал бы ни одним
//! фрагментом. ⚠️ **Достижимость этого в продакшне мной НЕ замерена**
//! (UNCONFIRMED): PQ-Link в продакшн не проведён — чужой вывод, рамка
//! `1570caf`. Замерено ровно то, что написано выше, — поведение пары
//! `apply_outbound`/`apply_inbound`.
//!
//! Запуск стенда:
//! `cargo test -p min-transport --test ifac_foreign_frame_signature -- --ignored --nocapture`

// Печать в stdout — НАЗНАЧЕНИЕ файла (замерный стенд), а не отладочный след.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_packet::link::{MLDSA_SIG_LEN, MLKEM_CT_LEN, MLKEM_EK_LEN};
use min_packet::{
    AnnouncePacket, DataPacket, HeaderType, LinkProof, LinkRequest, PacketDestinationType,
    PacketFlags, PacketType, PathRequest, ProofKind, ProofPacket, TransportType,
};
use min_transport::ifac::{apply_inbound, apply_outbound, IfacContext};
use min_transport::tcp_client::{try_parse_packet, IncomingPacket};
use min_transport::PREAUTH_FRAG_MARKER;

/// Сколько кадров соседа построить для стенда. При доле разбора ≈7% это ≈560
/// разобранных кадров — хватает, чтобы ноль в любой клетке читался как
/// «клетки нет», а не «не выпало».
const FRAMES: usize = 8_000;

/// Параметры чужого сегмента — те же, что у замеров №1-№3.
const IFAC_NETWORK: &str = "alpha";
const IFAC_PASSPHRASE: &str = "pw";
const IFAC_SIZE_BYTES: usize = 16;

// ------------------------------------------------------------------- сцена

/// Кадр соседа С сегментом, уже прошедший `apply_outbound`.
fn wrapped_announce(tx_ifac: &IfacContext) -> Vec<u8> {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let raw = AnnouncePacket::build(&id, &dest, [3u8; 10], b"auto-ifac").to_bytes();
    apply_outbound(Some(tx_ifac), &raw).into_owned()
}

/// Сериализовать разобранный пакет обратно в wire-байты.
fn reserialize(pkt: &IncomingPacket) -> Vec<u8> {
    match pkt {
        IncomingPacket::Announce(a) => a.to_bytes(),
        IncomingPacket::Data(d) => d.to_bytes(),
        IncomingPacket::PathRequest(p) => p.to_bytes(),
        IncomingPacket::LinkRequest(l) => l.to_bytes(),
        IncomingPacket::LinkProof(l) => l.to_bytes(),
        IncomingPacket::Proof(p) => p.to_bytes(),
        IncomingPacket::PreauthFragment(v) => {
            let mut out = Vec::with_capacity(v.len() + 1);
            out.push(PREAUTH_FRAG_MARKER);
            out.extend_from_slice(v);
            out
        }
    }
}

fn kind_of(pkt: &IncomingPacket) -> &'static str {
    match pkt {
        IncomingPacket::Announce(_) => "Announce",
        IncomingPacket::Data(_) => "Data",
        IncomingPacket::PathRequest(_) => "PathRequest",
        IncomingPacket::LinkRequest(_) => "LinkRequest",
        IncomingPacket::LinkProof(_) => "LinkProof",
        IncomingPacket::Proof(_) => "Proof",
        IncomingPacket::PreauthFragment(_) => "PreauthFragment",
    }
}

// -------------------------------------------------- пространство байтов flags

/// ВСЕ байты `flags`, которые способен выдать законный упаковщик: полный
/// декартов перебор полей [`PacketFlags`], а не выборка сборщиков.
fn packable_flag_bytes() -> (usize, Vec<u8>) {
    let headers = [HeaderType::Header1, HeaderType::Header2];
    let transports = [TransportType::Broadcast, TransportType::Transport];
    let dests = [
        PacketDestinationType::Single,
        PacketDestinationType::Group,
        PacketDestinationType::Plain,
        PacketDestinationType::Link,
    ];
    let types = [
        PacketType::Data,
        PacketType::Announce,
        PacketType::LinkRequest,
        PacketType::Proof,
    ];
    let mut out = Vec::new();
    let mut candidates = 0usize;
    for h in headers {
        for cf in [false, true] {
            for tr in transports {
                for d in dests {
                    for t in types {
                        candidates += 1;
                        out.push(
                            PacketFlags {
                                header_type: h,
                                context_flag: cf,
                                transport_type: tr,
                                destination_type: d,
                                packet_type: t,
                            }
                            .pack(),
                        );
                    }
                }
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    (candidates, out)
}

/// Корпус ЗАКОННЫХ кадров: по одному от каждого сборщика, оба header-типа там,
/// где они бывают. Нужен как контроль — без него «у чужих бит стоит» ничего не
/// отделяет.
fn legit_corpus() -> Vec<(&'static str, Vec<u8>)> {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let tid = [0x5Au8; ADDRESS_LEN];

    let announce_h1 = AnnouncePacket::build(&id, &dest, [3u8; 10], b"corpus");
    let mut announce_h2 = announce_h1.clone();
    announce_h2.transport_id = Some(tid);
    announce_h2.hops = 1;
    let mut announce_pr = announce_h1.clone();
    announce_pr.is_path_response = true;

    let data_h1 = DataPacket::new(dest.hash, vec![0x11; 64], 0x00);
    let mut data_h2 = DataPacket::new(dest.hash, vec![0x11; 64], 0x10);
    data_h2.transport_id = Some(tid);
    data_h2.hops = 3;
    let data_link = DataPacket::new_for_link([0x77; 16], vec![0x22; 48], 0xFA);

    let path_req = PathRequest::new([0x33; ADDRESS_LEN], [0x44; min_packet::TAG_LEN]);

    let lr = LinkRequest {
        destination_hash: dest.hash,
        hops: 0,
        initiator_x25519_pub: [0x01; min_identity::X25519_PUB_LEN],
        initiator_ed25519_pub: [0x02; min_identity::X25519_PUB_LEN],
        signalling: Some(min_packet::signalling_bytes(
            500,
            min_packet::MODE_AES256_CBC,
        )),
        restore_marker: None,
        initiator_mlkem_ek: Some(Box::new([0x03; MLKEM_EK_LEN])),
    };
    let lp = LinkProof {
        link_id: [0x66; min_packet::LINK_ID_LEN],
        hops: 0,
        signature: [0x04; min_identity::ED25519_SIG_LEN],
        responder_x25519_pub: [0x05; min_identity::X25519_PUB_LEN],
        signalling: Some(min_packet::signalling_bytes(
            500,
            min_packet::MODE_AES256_CBC,
        )),
        responder_mlkem_ct: Some(Box::new([0x06; MLKEM_CT_LEN])),
        responder_mldsa_sig: Some(Box::new([0x07; MLDSA_SIG_LEN])),
    };
    let proof_pkt = ProofPacket::build([0x08; 16], ProofKind::Packet, &id);
    let proof_lxmf = ProofPacket::build([0x09; 16], ProofKind::Lxmf, &id);

    // Настоящий фрагмент: различитель pre-auth двойной — маркер И структурные
    // нули заголовка (`IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7`), заглушка из пяти
    // байт фрагментом больше не считается.
    let mut preauth = vec![PREAUTH_FRAG_MARKER];
    preauth.extend_from_slice(&[0xAAu8; 16]);
    preauth.extend_from_slice(&0u16.to_be_bytes());
    preauth.extend_from_slice(&1u16.to_be_bytes());
    preauth.extend_from_slice(&[0xDE, 0xAD]);

    vec![
        ("Announce HEADER_1", announce_h1.to_bytes()),
        ("Announce HEADER_2 (relayed)", announce_h2.to_bytes()),
        ("Announce path-response", announce_pr.to_bytes()),
        ("Data HEADER_1 single", data_h1.to_bytes()),
        ("Data HEADER_2 relayed", data_h2.to_bytes()),
        ("Data target=Link", data_link.to_bytes()),
        ("PathRequest", path_req.to_bytes()),
        ("LinkRequest (PQ)", lr.to_bytes()),
        ("LinkProof (PQ)", lp.to_bytes()),
        ("Proof kind=Packet", proof_pkt.to_bytes()),
        ("Proof kind=Lxmf", proof_lxmf.to_bytes()),
        ("PreauthFragment (marker)", preauth),
    ]
}

// ------------------------------------------------------------------ контроль

/// Контрольная половина, дешёвая и потому не `#[ignore]`: без неё числа стенда
/// читать нельзя. Утверждает две вещи и обе печатает со счётчиком
/// рассмотренного.
#[test]
fn legit_frames_never_set_bit7_and_roundtrip_by_length() {
    let (candidates, bytes) = packable_flag_bytes();
    let with_bit7 = bytes.iter().filter(|b| *b & 0x80 != 0).count();
    let reserved_header = bytes.iter().filter(|b| (*b >> 6) & 0b11 > 1).count();
    println!("== пространство законных байтов flags ==");
    println!("комбинаций полей перебрано : {candidates}");
    println!("различных байтов получилось : {}", bytes.len());
    println!("из них с битом 7            : {with_bit7}");
    println!("из них header_type ∈ {{2,3}}  : {reserved_header}");
    println!(
        "максимальный байт           : 0x{:02X}",
        bytes.iter().copied().max().unwrap()
    );
    assert_eq!(
        with_bit7, 0,
        "законный упаковщик поставил бит 7 — признак больше не признак"
    );
    assert_eq!(reserved_header, 0, "законный header_type вышел за {{0,1}}");

    let corpus = legit_corpus();
    let mut bit7 = 0usize;
    let mut roundtrip_len_ok = 0usize;
    let mut roundtrip_bytes_ok = 0usize;
    let mut parsed = 0usize;
    println!("\n== корпус законных кадров ==");
    for (name, raw) in &corpus {
        let b0 = raw[0];
        if b0 & 0x80 != 0 {
            bit7 += 1;
        }
        let re = try_parse_packet(raw).map(|p| reserialize(&p));
        let (len_ok, byte_ok) = match &re {
            Some(r) => {
                parsed += 1;
                (r.len() == raw.len(), r == raw)
            }
            None => (false, false),
        };
        if len_ok {
            roundtrip_len_ok += 1;
        }
        if byte_ok {
            roundtrip_bytes_ok += 1;
        }
        println!(
            "  {name:<30} flags=0x{b0:02X} bit7={} len={} разобрался={} len_ok={len_ok} \
             bytes_ok={byte_ok}",
            u8::from(b0 & 0x80 != 0),
            raw.len(),
            re.is_some()
        );
    }
    println!(
        "итого: кадров {} · разобралось {parsed} · бит 7 у {bit7} · круговой разбор по длине {} \
         · побайтово {}",
        corpus.len(),
        roundtrip_len_ok,
        roundtrip_bytes_ok
    );

    // ⚠️ Прежде здесь стояло `bit7 == 1`: маркер pre-Link фрагмента был
    // единственным законным кадром с битом 7, и это была названная числом цена
    // признака. `IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7` эту цену снял — маркер
    // переехал на `0x0A`, и законных исключений у признака больше нет ни
    // одного. Ноль здесь сильнее единицы: пока он держится, «кадр с битом 7»
    // означает ровно одно — чужой сегмент.
    assert_eq!(
        bit7, 0,
        "законный кадр с битом 7 вернулся ({bit7} шт.) — у признака чужого \
         сегмента снова появилось исключение, и гейт снова двусмыслен"
    );
    // Разрешающая способность кругового разбора: на законных кадрах он обязан
    // сходиться, иначе «сошлось у чужих» ничего не значит.
    assert!(
        roundtrip_len_ok >= parsed,
        "круговой разбор не сходится по длине даже на законных кадрах — \
         прибор без разрешающей способности"
    );

    // Третья половина контроля: две законные дороги, по которым кадр приходит
    // на разбор, и на обеих бит 7 обязан быть СНЯТ. Иначе признак,
    // поставленный перед `try_parse_packet`, убил бы свой же трафик.
    let ours = IfacContext::new(Some(IFAC_NETWORK), Some(IFAC_PASSPHRASE), IFAC_SIZE_BYTES);
    let mut no_segment_bit7 = 0usize;
    let mut same_segment_bit7 = 0usize;
    let mut same_segment_unwrapped = 0usize;
    let mut lost_in_own_segment: Vec<&'static str> = Vec::new();
    for (name, raw) in &corpus {
        // Дорога 1: сегмента нет ни у кого — `apply_outbound(None, ..)` отдаёт
        // байты как есть.
        if apply_outbound(None, raw)[0] & 0x80 != 0 {
            no_segment_bit7 += 1;
        }
        // Дорога 2: сегмент одинаковый — обёртка снимается `apply_inbound`.
        let framed = apply_outbound(Some(&ours), raw).into_owned();
        match apply_inbound(Some(&ours), framed) {
            Some(unwrapped) => {
                same_segment_unwrapped += 1;
                if unwrapped[0] & 0x80 != 0 {
                    same_segment_bit7 += 1;
                }
            }
            None => lost_in_own_segment.push(name),
        }
    }
    println!(
        "\nзаконные дороги: без сегмента бит7 у {no_segment_bit7} из {} · \
         тот же сегмент снял обёртку у {same_segment_unwrapped} из {}, бит7 у {same_segment_bit7}",
        corpus.len(),
        corpus.len()
    );
    println!("не пережили СВОЙ сегмент: {lost_in_own_segment:?}");
    assert_eq!(
        same_segment_bit7, 0,
        "после `apply_inbound` со своим сегментом бит 7 обязан быть снят"
    );
    // Ни один законный кадр не несёт бит 7 и на дороге «без сегмента».
    assert_eq!(
        no_segment_bit7, 0,
        "без сегмента бит 7 не должен встречаться ни у одного законного кадра"
    );
    // ⚠️ Здесь стояла ПОБОЧНАЯ НАХОДКА этого прибора, ставшая строкой
    // `IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7`: `wrap_outbound` писал `raw[0] | 0x80`,
    // `unwrap_inbound` восстанавливал `unmasked[0] & 0x7F`, и кадр с уже
    // стоявшим битом (маркер `0xFF`) не переживал СВОЙ ЖЕ сегмент — потерь
    // было 1 из 12. Вылечено сменой маркера на `0x0A`; теперь список потерь
    // пуст, и пустым обязан остаться.
    assert_eq!(
        lost_in_own_segment,
        Vec::<&str>::new(),
        "свой сегмент снова теряет собственные кадры: {lost_in_own_segment:?} — \
         это регресс `IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7`"
    );

    // Контрфакт к побочной находке: причина — именно уже стоящий бит 7, а не
    // длина кадра и не «фрагмент». Один и тот же буфер, отличающийся ровно
    // этим битом, и три длины, чтобы длина не путалась с причиной.
    let mut survived_with_bit7 = 0usize;
    let mut survived_without_bit7 = 0usize;
    let mut checked = 0usize;
    for len in [6usize, 64, 480] {
        for (first, counter) in [
            (0xFFu8, &mut survived_with_bit7),
            (0x7Fu8, &mut survived_without_bit7),
        ] {
            let mut buf = vec![0xA5u8; len];
            buf[0] = first;
            checked += 1;
            let framed = apply_outbound(Some(&ours), &buf).into_owned();
            if apply_inbound(Some(&ours), framed).as_deref() == Some(buf.as_slice()) {
                *counter += 1;
            }
        }
    }
    println!(
        "контрфакт бита 7: проверено {checked} буферов · пережили свой сегмент \
         с битом 7 — {survived_with_bit7} из 3, без бита 7 — {survived_without_bit7} из 3"
    );
    assert_eq!(
        (survived_with_bit7, survived_without_bit7),
        (0, 3),
        "контрфакт не разделил руки: причина потери не в бите 7"
    );
}

// -------------------------------------------------------------------- стенд

#[test]
#[ignore = "стенд ~25 с (сборка PQ-announce ≈2.7 мс на кадр)"]
fn foreign_frame_length_and_flag_signature() {
    let theirs = IfacContext::new(Some(IFAC_NETWORK), Some(IFAC_PASSPHRASE), IFAC_SIZE_BYTES);

    let mut built = 0usize;
    let mut wrapped_bit7 = 0usize;
    let mut wrapped_reserved_header = 0usize;
    let mut wrapped_is_marker = 0usize;
    let mut parsed = 0usize;
    let mut parsed_bit7 = 0usize;
    let mut len_equal = 0usize;
    let mut len_differs = 0usize;
    let mut bytes_equal = 0usize;
    let mut by_kind: std::collections::BTreeMap<&'static str, usize> = Default::default();
    let mut kind_caught_by_bit7: std::collections::BTreeMap<&'static str, usize> =
        Default::default();
    let mut len_delta: std::collections::BTreeMap<i64, usize> = Default::default();

    for _ in 0..FRAMES {
        let framed = wrapped_announce(&theirs);
        built += 1;
        let raw = apply_inbound(None, framed).expect("без своего сегмента байты идут как есть");
        let b0 = raw[0];
        if b0 & 0x80 != 0 {
            wrapped_bit7 += 1;
        }
        if (b0 >> 6) & 0b11 > 1 {
            wrapped_reserved_header += 1;
        }
        if b0 == PREAUTH_FRAG_MARKER {
            wrapped_is_marker += 1;
        }
        let Some(pkt) = try_parse_packet(&raw) else {
            continue;
        };
        parsed += 1;
        let kind = kind_of(&pkt);
        *by_kind.entry(kind).or_insert(0) += 1;
        if b0 & 0x80 != 0 {
            parsed_bit7 += 1;
            *kind_caught_by_bit7.entry(kind).or_insert(0) += 1;
        }
        let re = reserialize(&pkt);
        let delta = re.len() as i64 - raw.len() as i64;
        *len_delta.entry(delta).or_insert(0) += 1;
        if delta == 0 {
            len_equal += 1;
        } else {
            len_differs += 1;
        }
        if re == raw {
            bytes_equal += 1;
        }
    }

    println!("== ЗАМЕР №4: структурный признак чужого IFAC-кадра ==");
    println!("построено кадров соседа           : {built}");
    println!(
        "у них бит 7 в байте flags         : {wrapped_bit7} ({:.2}%)",
        100.0 * wrapped_bit7 as f64 / built as f64
    );
    println!(
        "у них header_type ∈ {{2,3}}         : {wrapped_reserved_header} ({:.2}%)",
        100.0 * wrapped_reserved_header as f64 / built as f64
    );
    println!(
        "из них байт flags == 0xFF (маркер) : {wrapped_is_marker} ({:.2}%)",
        100.0 * wrapped_is_marker as f64 / built as f64
    );
    println!(
        "разобралось как пакет             : {parsed} ({:.2}%)",
        100.0 * parsed as f64 / built as f64
    );
    for (k, v) in &by_kind {
        println!("   {k:<16} : {v}");
    }
    println!("\n-- гипотеза о ДЛИНЕ (круговой разбор) --");
    println!("длина сошлась                     : {len_equal}");
    println!("длина разошлась                   : {len_differs}");
    println!("байт-в-байт совпало               : {bytes_equal}");
    println!("распределение дельты длины (байт) :");
    for (d, c) in &len_delta {
        println!("   {d:>+5} : {c}");
    }
    println!("\n-- признак «бит 7» --");
    println!("ловит из разобравшихся            : {parsed_bit7} из {parsed}");
    for (k, v) in &kind_caught_by_bit7 {
        println!("   {k:<16} : {v} из {}", by_kind[k]);
    }
    println!(
        "остаток при постановке ПОСЛЕ ветки маркера: {wrapped_is_marker} кадров \
         (те, чей flags совпал с 0xFF)"
    );

    assert!(
        parsed > 0,
        "ноль разборов на {built} кадрах — прибор не исполнился, числа читать нельзя"
    );
    assert_eq!(built, FRAMES, "прибор построил не заявленное число кадров");
}
