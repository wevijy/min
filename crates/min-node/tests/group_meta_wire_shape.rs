//! `GROUP-META-CLEAR-LXMF`: **что о группе узнаёт релей, не имея ни одного
//! ключа.**
//!
//! Запись бэклога утверждала: групповая мета едет «signed clear LXMF», а
//! потому «состав группы и факт приглашения видны любому релею на пути».
//! Инструмента, который бы это ПОКАЗАЛ, не было ни одного — а без него ноль
//! в отчёте читается как «не видно», хотя означает «не смотрели».
//!
//! Релей здесь моделируется буквально: ему дают ровно те байты, что уходят в
//! `transport.broadcast`, и НИ ОДНОГО ключа. Четыре разных вопроса, которые
//! запись смешивала в один:
//!
//! | вопрос | чем меряем | что вышло |
//! |---|---|---|
//! | видно ли СОДЕРЖИМОЕ (кто кого зовёт, состав) | поиск известных байт в проводе | **нет**, всё запечатано AEAD'ом |
//! | видно ли, что это НЕ переписка | `destination_type` в байте `[0]` | **да**, SINGLE против LINK — без единого замера длины |
//! | видно ли, что это групповая мета среди прочей opportunistic-меты | длина против полосы SINGLE-класса | **да**, 4407 Б против 227..=475 |
//! | видно ли, КЕМ адресат приходится группе | длина и ЧИСЛО пакетов на адресата | **уже нет** (замеры 3-4) |
//!
//! То есть вывод записи держится, а названная в ней причина — нет, и дважды.
//! Дело не в открытом тексте (его нет) и не только в длине: тело 1-1 сегодня
//! вообще не ходит SINGLE-пакетом, поэтому первым признаком идёт КЛАСС кадра,
//! а длина — вторым. Шифрованием не лечится ни то, ни другое: XChaCha20
//! поточный (`ciphertext.len() == plaintext.len()`), набивки в конверте нет, а
//! байт `[0]` не шифруется вовсе.
//!
//! Контрольные руки обязательны в каждом замере: в первом — тот же поиск по
//! НЕзашифрованному LXMF (иначе «не нашли» неотличимо от «искали не то»), во
//! втором — `kp_req`, который в полосу попадает (иначе полоса могла бы
//! оказаться выдуманно узкой), в третьем — контрфакт «до» на той же сцене, в
//! пятом — два 1-1 сообщения разной длины (иначе «класс» был бы просто другим
//! именем для размера).
//!
//! Honest-boundary: меряется провод, а не эфир. Тайминги, порядок отправки и
//! радио-отпечаток интерфейса — вне этого инструмента.

// Печать в stdout/stderr здесь — НАЗНАЧЕНИЕ файла (бинарь/пример/тест), а не
// отладочный след. Правило «в библиотеке только tracing» (workspace-линт
// print_stdout) к нему не относится, поэтому снято адресно, а не глобально.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::group_session::GroupRegistry;
use min_packet::{DataPacket, CONTEXT_NONE};
use std::collections::{BTreeMap, BTreeSet};

/// Ровно то, что делает `send_opportunistic` после проверки `is_pq_bound`:
/// шифрование к получателю + `DataPacket` + байты в эфир.
fn on_the_wire(
    recipient: &min_identity::PublicIdentity,
    dest_hash: [u8; ADDRESS_LEN],
    signed_lxmf: &[u8],
) -> Vec<u8> {
    let envelope = min_crypto::encrypt(recipient, signed_lxmf);
    DataPacket::new(dest_hash, envelope, CONTEXT_NONE).to_bytes()
}

fn lxmf_dest(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&id.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

/// Настоящие MLS-артефакты: Alice заводит группу с Bob'ом, затем добавляет
/// Carol. Меряется ЗАЛП добавления Carol — Welcome ей, Commit и
/// welcome_relay Bob'у.
struct Invite {
    alice: PrivateIdentity,
    bob: PrivateIdentity,
    carol_dest: [u8; ADDRESS_LEN],
    bob_kp: Vec<u8>,
    welcome: Vec<u8>,
    commit: Vec<u8>,
    group_id: Vec<u8>,
}

fn real_invite() -> Invite {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let bob_id: [u8; ADDRESS_LEN] = bob.public().hash();
    let carol_id: [u8; ADDRESS_LEN] = carol.public().hash();

    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_id], &mut alice_store, 1_000)
        .unwrap();

    let mut bob_reg = GroupRegistry::new();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    alice_reg
        .handle_kp_response(bob_id, &bob_kp, &mut alice_store)
        .unwrap()
        .unwrap();

    // Commit появляется только со второго члена: без Carol'ы у Bob'а не было
    // бы настоящего Commit'а, и залп мерился бы на заготовке.
    let mut carol_reg = GroupRegistry::new();
    alice_reg
        .register_pending_invite(&alice, &gid, carol_id, 2_000)
        .unwrap();
    let carol_kp = carol_reg
        .handle_kp_request(&carol, alice.public().hash(), 1_000)
        .unwrap();
    let out = alice_reg
        .handle_kp_response(carol_id, &carol_kp, &mut alice_store)
        .unwrap()
        .unwrap();

    Invite {
        alice,
        bob,
        carol_dest: Destination::single_input(&carol.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash,
        bob_kp,
        welcome: out.welcome_bytes,
        commit: out.commit_bytes,
        group_id: gid,
    }
}

/// Пакеты ЗАЛПА add-member — тем же builder'ом и с тем же anchor'ом, что и
/// арм `kp_resp` в `node_loop` (`owner_pubkey` берётся `public_hybrid_bytes`,
/// 2016 Б; на 64-байтном ключе замер вышел бы втрое меньше настоящего).
///
/// `GROUP-BURST-SORTS-RECIPIENTS`: payload ОДИН на всех получателей, включая
/// новичка — Welcome, Commit и relay-target одним полем-тройкой. Длина от
/// ключа получателя не зависит (XChaCha20 поточный), поэтому тут все три
/// шифруются на один и тот же публичный ключ: меряется длина, не адресация.
///
/// Возвращает `(класс, адресат, провод)`: адресат нужен третьему замеру —
/// вопрос там не «какой длины пакет», а «делит ли провод ПОЛУЧАТЕЛЕЙ».
fn burst_wires(inv: &Invite) -> Vec<(&'static str, [u8; ADDRESS_LEN], Vec<u8>)> {
    let bob_dest = lxmf_dest(&inv.bob);
    let bob_pub = inv.bob.public();
    let owner_pubkey = inv.alice.public_hybrid_bytes();
    let owner_sig = inv
        .alice
        .sign(&min_node::node::welcome_owner_anchor_msg(&inv.welcome));

    [("залп→новичок", inv.carol_dest), ("залп→старый", bob_dest)]
        .into_iter()
        .map(|(class, dest)| {
            let wire = on_the_wire(
                &bob_pub,
                dest,
                &min_lxmf::build_mls_add_burst_anchored(
                    &inv.alice,
                    dest,
                    1.0,
                    &inv.carol_dest,
                    &inv.welcome,
                    &inv.group_id,
                    &inv.commit,
                    &owner_pubkey,
                    &owner_sig,
                ),
            );
            (class, dest, wire)
        })
        .collect()
}

/// **Контрфакт «до»** на той же сцене: прежняя раскладка залпа — Welcome
/// новичку, Commit и отдельный `welcome_relay` каждому старому члену.
///
/// Builder'ы живы (они же обслуживают retry-тик и форвард relayer'а), поэтому
/// «до» меряется тем же прогоном, а не хранится числом в отчёте: снятие
/// дефекта видно как РАЗНИЦА двух рук, а не как утверждение про прошлое.
fn legacy_burst_wires(inv: &Invite) -> Vec<(&'static str, [u8; ADDRESS_LEN], Vec<u8>)> {
    let bob_dest = lxmf_dest(&inv.bob);
    let bob_pub = inv.bob.public();
    let owner_pubkey = inv.alice.public_hybrid_bytes();
    let owner_sig = inv
        .alice
        .sign(&min_node::node::welcome_owner_anchor_msg(&inv.welcome));

    vec![
        (
            "welcome→новичок",
            inv.carol_dest,
            on_the_wire(
                &bob_pub,
                inv.carol_dest,
                &min_lxmf::build_mls_welcome_anchored(
                    &inv.alice,
                    inv.carol_dest,
                    1.0,
                    &inv.welcome,
                    &owner_pubkey,
                    &owner_sig,
                ),
            ),
        ),
        (
            "commit→старый",
            bob_dest,
            on_the_wire(
                &bob_pub,
                bob_dest,
                &min_lxmf::build_mls_commit(&inv.alice, bob_dest, 1.0, &inv.commit),
            ),
        ),
        (
            "relay→старый",
            bob_dest,
            on_the_wire(
                &bob_pub,
                bob_dest,
                &min_lxmf::build_mls_welcome_relay_anchored(
                    &inv.alice,
                    bob_dest,
                    1.0,
                    &inv.carol_dest,
                    &inv.welcome,
                    &inv.group_id,
                    &owner_pubkey,
                    &owner_sig,
                ),
            ),
        ),
    ]
}

/// Мета-пакеты ВНЕ залпа: рукопожатие приглашения.
fn handshake_wires(inv: &Invite) -> Vec<(&'static str, Vec<u8>)> {
    let bob_dest = lxmf_dest(&inv.bob);
    let alice_dest = lxmf_dest(&inv.alice);
    vec![
        (
            "kp_req",
            on_the_wire(
                &inv.bob.public(),
                bob_dest,
                &min_lxmf::build_kp_request(&inv.alice, bob_dest, 1.0),
            ),
        ),
        (
            "kp_resp",
            on_the_wire(
                &inv.alice.public(),
                alice_dest,
                &min_lxmf::build_kp_response(&inv.bob, alice_dest, 1.0, &inv.bob_kp),
            ),
        ),
    ]
}

/// Опорная рука: opportunistic SINGLE-пакет тем же отправителем тому же
/// получателю. Длина провода для текста в `n` байт.
///
/// **Это НЕ путь обычной переписки** — так когда-то ехало тело 1-1, а сегодня
/// оно перехватывается в `node_loop` и уходит Link-пакетом (замер 5). Через
/// этот builder идут channel-посты, квитанции и прочая opportunistic-мета, и
/// полоса ниже описывает именно их класс.
fn opportunistic_wire_len(alice: &PrivateIdentity, bob: &PrivateIdentity, n: usize) -> usize {
    let (wire, _) = min_node::sender::build_lxmf_datapacket(
        alice,
        &bob.public(),
        lxmf_dest(bob),
        b"",
        &vec![b'a'; n],
        1.0,
        None,
        None,
    )
    .unwrap();
    wire.len()
}

/// Полоса длин, достижимых opportunistic-сообщением в ОДНОМ пакете.
fn opportunistic_single_packet_band(inv: &Invite) -> BTreeSet<usize> {
    let ceiling = min_packet::mtu::ORIGINATOR_WIRE_MAX;
    let mut band = BTreeSet::new();
    let mut n = 0usize;
    loop {
        let len = opportunistic_wire_len(&inv.alice, &inv.bob, n);
        if len > ceiling {
            break;
        }
        band.insert(len);
        n += 1;
    }
    band
}

/// **Замер 1: содержимое не видно.** Это и есть опровержение записи: «clear
/// LXMF» — имя send-пути (мимо PQXDH-сессии), а не свойство провода.
/// `send_opportunistic` шифрует `min_crypto::encrypt`'ом, и релей не достаёт
/// из пакета ни group_id, ни Welcome, ни адрес второго участника.
#[test]
fn a_relay_without_keys_finds_nothing_of_the_group_in_the_wire() {
    let inv = real_invite();
    let bob_dest = lxmf_dest(&inv.bob);
    let alice_dest = lxmf_dest(&inv.alice);

    // Адрес ПОЛУЧАТЕЛЯ пакета из поиска исключён намеренно: на проводе он
    // обязан быть, иначе пакет некому вручить, и ровно так же выглядит любое
    // 1-1 сообщение. Всё остальное в списке — уже про группу.
    let hunt = |wire: &[u8], addressee: [u8; ADDRESS_LEN]| -> Vec<&'static str> {
        let needles: Vec<(&'static str, Vec<u8>)> = vec![
            ("адрес новичка", inv.carol_dest.to_vec()),
            ("адрес старого члена", bob_dest.to_vec()),
            ("адрес владельца", alice_dest.to_vec()),
            ("group_id", inv.group_id.clone()),
            ("welcome_bytes[..32]", inv.welcome[..32].to_vec()),
            ("commit_bytes[..32]", inv.commit[..32].to_vec()),
            ("keypackage[..32]", inv.bob_kp[..32].to_vec()),
        ];
        needles
            .into_iter()
            .filter(|(_, n)| n.as_slice() != addressee.as_slice())
            .filter(|(_, n)| wire.windows(n.len()).any(|w| w == n.as_slice()))
            .map(|(what, _)| what)
            .collect()
    };

    for (class, addressee, wire) in burst_wires(&inv) {
        let seen = hunt(&wire, addressee);
        assert!(
            seen.is_empty(),
            "залп, класс {class}: релей без ключей вычитал из провода {seen:?}"
        );
    }
    for (class, wire) in handshake_wires(&inv) {
        let addressee = if class == "kp_req" {
            bob_dest
        } else {
            alice_dest
        };
        let seen = hunt(&wire, addressee);
        assert!(
            seen.is_empty(),
            "рукопожатие, класс {class}: релей без ключей вычитал из провода {seen:?}"
        );
    }

    // Контроль различителя: искать умеем. Тот же поиск по НЕзашифрованному
    // LXMF находит всё — значит пустые списки выше означают «запечатано», а
    // не «искали не тем поиском».
    let plain = min_lxmf::build_mls_welcome_relay_anchored(
        &inv.alice,
        bob_dest,
        1.0,
        &inv.carol_dest,
        &inv.welcome,
        &inv.group_id,
        &inv.alice.public_hybrid_bytes(),
        &inv.alice
            .sign(&min_node::node::welcome_owner_anchor_msg(&inv.welcome)),
    );
    for (what, needle) in [
        ("group_id", inv.group_id.clone()),
        ("welcome_bytes[..32]", inv.welcome[..32].to_vec()),
        ("адрес новичка", inv.carol_dest.to_vec()),
    ] {
        assert!(
            plain.windows(needle.len()).any(|w| w == needle.as_slice()),
            "контроль поиска провалился: «{what}» не найден даже в открытом \
             LXMF — значит пустые списки выше ничего не доказывают"
        );
    }
}

/// **Замер 2: внутри opportunistic-класса мета видна по размеру.** Половина
/// пина открытой строки `GROUP-META-SIZE-CLASS-VISIBLE`; вторая половина —
/// замер 5, и она сильнее.
///
/// Opportunistic-сообщение одним пакетом живёт в узкой полосе (потолок —
/// `ORIGINATOR_WIRE_MAX`), а групповая мета вдевятеро длиннее и в неё
/// физически не влезает. Значит среди пакетов ОДНОГО класса (SINGLE,
/// `CONTEXT_NONE`) релей отличает групповую мету по одному размеру.
///
/// Чего замер НЕ говорит, хотя запись это утверждала: что так мета отличается
/// от «обычной переписки». Тело 1-1 через этот builder не ходит (замер 5) —
/// полоса ниже принадлежит channel-постам и квитанциям.
///
/// Тест **фиксирует дефект**, а не его отсутствие: позеленевшее «влезло»
/// здесь означало бы, что мету увели на Resource-over-Link и строку пора
/// закрывать.
#[test]
fn group_meta_is_a_different_size_class_than_opportunistic_traffic() {
    let inv = real_invite();
    let band = opportunistic_single_packet_band(&inv);
    let lo = *band.iter().next().unwrap();
    let hi = *band.iter().next_back().unwrap();
    println!("полоса opportunistic-трафика одним пакетом: {lo}..={hi} байт");

    for (class, _, wire) in burst_wires(&inv) {
        println!("{class:>16}: {:>5} байт", wire.len());
        assert!(
            !band.contains(&wire.len()),
            "{class} ({} Б) вдруг попал в opportunistic-полосу — если это правда, \
             GROUP-META-SIZE-CLASS-VISIBLE пора закрывать",
            wire.len()
        );
    }

    let hs = handshake_wires(&inv);
    let len_of = |name: &str| {
        hs.iter()
            .find(|(c, _)| *c == name)
            .map(|(_, w)| w.len())
            .expect("класс построен")
    };
    let (kp_req_len, kp_resp_len) = (len_of("kp_req"), len_of("kp_resp"));
    println!("{:>16}: {kp_resp_len:>5} байт", "kp_resp");
    assert!(
        !band.contains(&kp_resp_len),
        "kp_resp ({kp_resp_len} Б) внутри opportunistic-полосы — замер устарел"
    );

    // Контрольная рука полосы: `kp_req` в неё ПОПАДАЕТ. Без этого «всё вне
    // полосы» могло бы означать просто выдуманно узкую полосу.
    println!(
        "{:>16}: {kp_req_len:>5} байт (контроль — внутри полосы)",
        "kp_req"
    );
    assert!(
        band.contains(&kp_req_len),
        "контроль полосы провалился: даже kp_req ({kp_req_len} Б) вне \
         {lo}..={hi} — полоса измерена неверно"
    );
}

/// **Замер 3: залп больше не сортирует своих получателей — ни по длине, ни по
/// ЧИСЛУ пакетов.** Пин строки `GROUP-BURST-SORTS-RECIPIENTS`.
///
/// Целого залпа в mesh'е не видит никто, но свой кусок видит каждый узел на
/// пути — и раньше кусок сам себя называл: новичку уезжал ОДИН пакет одной
/// длины, старому члену — ДВА пакета двух других длин. Два различителя, и
/// набивка до общей длины закрывала только первый.
///
/// Теперь payload залпа один на всех: Welcome, Commit и relay-target едут
/// одним полем-тройкой, а роль получателя читает сам получатель по
/// `target_dest_hash`. Обе величины сравнялись.
///
/// Контрфакт «до» строится теми же живыми builder'ами на ТОЙ ЖЕ сцене — без
/// него «одна длина» неотличимо от «сцена выродилась».
#[test]
fn the_burst_no_longer_sorts_its_recipients() {
    let inv = real_invite();

    let legacy = legacy_burst_wires(&inv);
    let mut legacy_per_recipient: BTreeMap<[u8; ADDRESS_LEN], Vec<usize>> = BTreeMap::new();
    for (class, dest, wire) in &legacy {
        println!(
            "до  {class:>16} → {}: {:>5} байт",
            hex::encode(dest),
            wire.len()
        );
        legacy_per_recipient
            .entry(*dest)
            .or_default()
            .push(wire.len());
    }
    let legacy_sizes: BTreeSet<usize> = legacy.iter().map(|(_, _, w)| w.len()).collect();
    let legacy_counts: BTreeSet<usize> = legacy_per_recipient.values().map(|v| v.len()).collect();
    println!(
        "до:  длин {}, пакетов на адресата {legacy_counts:?}",
        legacy_sizes.len()
    );
    assert_eq!(
        legacy_sizes.len(),
        3,
        "контрфакт «до» должен давать три разные длины, получено {legacy_sizes:?} —          сцена выродилась, и сравнивать не с чем"
    );
    assert_eq!(
        legacy_counts,
        BTreeSet::from([1, 2]),
        "контрфакт «до» должен делить получателей 1 против 2, получено {legacy_counts:?}"
    );

    let wires = burst_wires(&inv);
    let mut per_recipient: BTreeMap<[u8; ADDRESS_LEN], Vec<usize>> = BTreeMap::new();
    for (class, dest, wire) in &wires {
        println!(
            "после {class:>15} → {}: {:>5} байт",
            hex::encode(dest),
            wire.len()
        );
        per_recipient.entry(*dest).or_default().push(wire.len());
    }

    let sizes: BTreeSet<usize> = wires.iter().map(|(_, _, w)| w.len()).collect();
    assert_eq!(
        sizes.len(),
        1,
        "длины пакетов залпа снова различаются ({sizes:?}) — релей опять читает          роль адресата по одному размеру"
    );

    let counts: BTreeSet<usize> = per_recipient.values().map(|v| v.len()).collect();
    assert_eq!(
        counts,
        BTreeSet::from([1]),
        "число пакетов на адресата: {counts:?}. Каждый получатель залпа обязан          получить РОВНО один пакет — иначе счёт снова выдаёт новичка"
    );
    assert_eq!(
        per_recipient.len(),
        2,
        "получателей залпа должно быть двое (новичок + старый член), получено {}",
        per_recipient.len()
    );

    // Цена: сколько эфира стоило уравнивание на этой сцене.
    let before: usize = legacy.iter().map(|(_, _, w)| w.len()).sum();
    let after: usize = wires.iter().map(|(_, _, w)| w.len()).sum();
    println!(
        "эфир залпа: было {before} Б в {} пакетах, стало {after} Б в {} пакетах          (дельта {:+} Б, {:+} пакета)",
        legacy.len(),
        wires.len(),
        after as i64 - before as i64,
        wires.len() as i64 - legacy.len() as i64,
    );
}

/// **Замер 4: цена уравнивания в эфире.** Уравнивание не бесплатно: новичок
/// теперь везёт ещё и Commit, который ему не нужен, зато каждый старый член
/// перестал получать второй пакет.
///
/// Считается на синтетических артефактах известной длины — вход берётся из
/// соседнего замера (`wire_group_meta_budget.rs`, `847`/`1803` Б Welcome и
/// `743`/`1143` Б Commit на 2 и 6 членов). Вопрос здесь арифметика залпа, а
/// не MLS, поэтому `GroupRegistry` не трогается: так число не зависит от
/// версии openmls.
///
/// Anchor берётся hybrid'ный (2016 Б), как в проде: на 32-байтном ключе цена
/// вышла бы заниженной втрое.
#[test]
fn the_price_of_equalising_the_burst_is_measured() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = lxmf_dest(&bob);
    let bob_pub = bob.public();
    let carol_dest = bob_dest; // адресат на длину не влияет
    let gid = vec![0x5au8; 16];
    let owner_pubkey = alice.public_hybrid_bytes();
    let owner_sig = [0x77u8; 64];

    let legacy_air = |w: &[u8], c: &[u8], existing: usize| -> (usize, usize) {
        let welcome = on_the_wire(
            &bob_pub,
            bob_dest,
            &min_lxmf::build_mls_welcome_anchored(
                &alice,
                bob_dest,
                1.0,
                w,
                &owner_pubkey,
                &owner_sig,
            ),
        )
        .len();
        let commit = on_the_wire(
            &bob_pub,
            bob_dest,
            &min_lxmf::build_mls_commit(&alice, bob_dest, 1.0, c),
        )
        .len();
        let relay = on_the_wire(
            &bob_pub,
            bob_dest,
            &min_lxmf::build_mls_welcome_relay_anchored(
                &alice,
                bob_dest,
                1.0,
                &carol_dest,
                w,
                &gid,
                &owner_pubkey,
                &owner_sig,
            ),
        )
        .len();
        (welcome + existing * (commit + relay), 1 + 2 * existing)
    };
    let burst_air = |w: &[u8], c: &[u8], existing: usize| -> (usize, usize) {
        let one = on_the_wire(
            &bob_pub,
            bob_dest,
            &min_lxmf::build_mls_add_burst_anchored(
                &alice,
                bob_dest,
                1.0,
                &carol_dest,
                w,
                &gid,
                c,
                &owner_pubkey,
                &owner_sig,
            ),
        )
        .len();
        ((existing + 1) * one, existing + 1)
    };

    // (число членов ПОСЛЕ добавления, welcome-артефакт, commit-артефакт)
    let scenes: [(usize, usize, usize); 2] = [(3, 1121, 867), (6, 1803, 1143)];
    let mut deltas = Vec::new();
    for (members, w_len, c_len) in scenes {
        let w = vec![0x11u8; w_len];
        let c = vec![0x33u8; c_len];
        let existing = members - 2;
        let (before_b, before_p) = legacy_air(&w, &c, existing);
        let (after_b, after_p) = burst_air(&w, &c, existing);
        println!(
            "группа {members} членов ({existing} старых): было {before_b} Б / \
             {before_p} пакетов, стало {after_b} Б / {after_p} пакетов \
             ({:+} Б, {:+} пакетов)",
            after_b as i64 - before_b as i64,
            after_p as i64 - before_p as i64,
        );
        deltas.push((
            members,
            after_b as i64 - before_b as i64,
            after_p as i64 - before_p as i64,
        ));
    }

    // Пакетов всегда меньше — это и есть механизм: второй пакет на члена исчез.
    for (members, _, dp) in &deltas {
        assert!(
            *dp < 0,
            "группа {members}: пакетов должно стать МЕНЬШЕ, дельта {dp}"
        );
    }
    // Байт больше — ровно на Commit, уехавший новичку. Цена названа числом,
    // а не словом «немного»: если она вдруг стала отрицательной или выросла
    // на порядок, посылку надо перечитать.
    for (members, db, _) in &deltas {
        assert!(
            (0..=1500).contains(db),
            "группа {members}: дельта эфира {db} Б вне ожидаемого 0..=1500 — \
             пересними цену"
        );
    }
}

/// Обычное 1-1 сообщение так, как оно ЕДЕТ СЕГОДНЯ: тело 1-1
/// (`NodeCommand::SendLxmf` с `channel_id_hex == None`) перехватывается в
/// `node_loop` до `handle_command` и уходит через secure-MLS поверх Link'а
/// (`handle_send_lxmf_secure_routed`, «НЕТ opportunistic-fallback для тела
/// 1-1»). Значит на проводе это **LINK**-пакет с `CONTEXT_RATCHET`, а не
/// SINGLE-пакет к dest-хешу.
fn one_to_one_secure_wire(alice: &PrivateIdentity, bob: &PrivateIdentity, n: usize) -> Vec<u8> {
    let lxmf = min_lxmf::build(alice, lxmf_dest(bob), 1.0, &vec![b'a'; n]);
    min_node::sender::build_ratchet_datapacket(&lxmf, &[0x5Au8; 16], 0, 0, &[0x33u8; 64])
}

/// Полоса длин, достижимых обычным 1-1 сообщением в ОДНОМ Link-пакете.
fn one_to_one_secure_band(alice: &PrivateIdentity, bob: &PrivateIdentity) -> BTreeSet<usize> {
    let ceiling = min_packet::mtu::ORIGINATOR_WIRE_MAX;
    let mut band = BTreeSet::new();
    let mut n = 0usize;
    loop {
        let len = one_to_one_secure_wire(alice, bob, n).len();
        if len > ceiling {
            break;
        }
        band.insert(len);
        n += 1;
    }
    band
}

/// Класс пакета, как его читает релей: `destination_type` из flags-байта и
/// байт `context`. Оба лежат в фиксированных позициях и не зашифрованы.
fn wire_class(wire: &[u8]) -> (min_packet::PacketDestinationType, u8) {
    let flags = min_packet::PacketFlags::unpack(wire[0]);
    let addr_len = match flags.destination_type {
        min_packet::PacketDestinationType::Link => min_packet::link::LINK_ID_LEN,
        _ => ADDRESS_LEN,
    };
    (flags.destination_type, wire[2 + addr_len])
}

/// **Замер 5: посылка `GROUP-META-SIZE-CLASS-VISIBLE` неполна — класс читается
/// из НУЛЕВОГО БАЙТА, а не из размера.**
///
/// Запись говорит: «групповая мета отличима от обычной переписки по одному
/// размеру пакета». Размер действительно различает — но он тут второй по силе
/// признак, и назвать первым его значит выбрать лечение, которое не работает.
///
/// Обычное 1-1 сообщение сегодня НЕ едет одним SINGLE-пакетом вовсе: тело 1-1
/// перехватывается в `node_loop` (`NodeCommand::SendLxmf` с
/// `channel_id_hex == None` → `handle_send_lxmf_secure_routed`) и уходит
/// **Link**-пакетом с `CONTEXT_RATCHET` поверх secure-MLS, fail-closed и без
/// opportunistic-fallback. Групповая мета уходит `send_opportunistic`'ом —
/// **SINGLE**-пакетом к dest-хешу с `CONTEXT_NONE`.
///
/// `destination_type` лежит в битах 2-3 flags-байта, то есть в байте `[0]`
/// каждого пакета, до всякой длины. Релей разделяет два класса, не измерив
/// ни одного размера и не расшифровав ни байта.
///
/// Контрольная рука обязательна и здесь: два 1-1 сообщения РАЗНОЙ длины
/// обязаны дать один и тот же класс — иначе «класс» был бы просто другим
/// именем для размера.
#[test]
fn the_traffic_class_is_read_from_byte_zero_not_from_the_size() {
    let inv = real_invite();

    let short = one_to_one_secure_wire(&inv.alice, &inv.bob, 1);
    let long = one_to_one_secure_wire(&inv.alice, &inv.bob, 200);
    println!(
        "1-1 secure: {} Б и {} Б, класс {:?} / {:?}",
        short.len(),
        long.len(),
        wire_class(&short),
        wire_class(&long)
    );
    assert_eq!(
        wire_class(&short),
        wire_class(&long),
        "контроль провалился: класс 1-1 меняется с длиной — тогда это не класс, \
         а размер под другим именем"
    );
    assert_eq!(
        wire_class(&short),
        (
            min_packet::PacketDestinationType::Link,
            min_packet::CONTEXT_RATCHET
        ),
        "тело 1-1 обязано ехать Link-пакетом с CONTEXT_RATCHET"
    );

    for (class, _, wire) in burst_wires(&inv) {
        let got = wire_class(&wire);
        println!("{class:>16}: {} Б, класс {got:?}", wire.len());
        assert_eq!(
            got,
            (
                min_packet::PacketDestinationType::Single,
                min_packet::CONTEXT_NONE
            ),
            "{class}: групповая мета едет SINGLE/CONTEXT_NONE"
        );
        assert_ne!(
            got,
            wire_class(&short),
            "{class}: класс совпал с 1-1 — если это правда, признак из байта [0] \
             закрыт и запись пора переписывать"
        );
    }

    // Тот же байт отделяет групповую мету и от рукопожатия приглашения —
    // они одного класса между собой, и оба не того класса, что переписка.
    for (class, wire) in handshake_wires(&inv) {
        assert_eq!(
            wire_class(&wire).0,
            min_packet::PacketDestinationType::Single,
            "{class}: рукопожатие тоже SINGLE"
        );
    }
}

/// **Замер 6: набивка до классов размера дефект НЕ закрывает — и это число, а
/// не мнение.** Альтернатива из бэклога отвергается здесь.
///
/// Чтобы попасть в класс обычной переписки, групповому мета-пакету надо
/// одновременно (а) сменить `destination_type` в байте `[0]` и (б) СЖАТЬСЯ до
/// полосы одного Link-пакета. Набивка умеет только увеличивать длину и байта
/// `[0]` не касается вовсе, поэтому не даёт ни (а), ни (б).
///
/// Печатается и цена единственного направления, которое обе половины закрывает
/// (Resource-over-Link): сколько частей потребует каждый класс при рабочем
/// `SDU`. Это вход в решение, а не решение.
#[test]
fn padding_cannot_move_group_meta_into_the_conversation_class() {
    let inv = real_invite();

    let band = one_to_one_secure_band(&inv.alice, &inv.bob);
    let lo = *band.iter().next().expect("полоса непуста");
    let hi = *band.iter().next_back().expect("полоса непуста");
    println!("полоса обычного 1-1 одним Link-пакетом: {lo}..={hi} байт");
    assert!(
        hi <= min_packet::mtu::ORIGINATOR_WIRE_MAX,
        "потолок полосы = ORIGINATOR_WIRE_MAX"
    );

    let sdu = min_resource::consts::SDU;
    for (class, _, wire) in burst_wires(&inv) {
        let shrink = wire.len().saturating_sub(hi);
        let parts = wire.len().div_ceil(sdu);
        println!(
            "{class:>16}: {} Б ⇒ до полосы надо СБРОСИТЬ {shrink} Б; \
             Resource'ом при SDU {sdu} — {parts} частей",
            wire.len()
        );
        assert!(
            shrink > 0,
            "{class} вдруг влез в полосу переписки — тогда посылку надо переписывать"
        );
        // Набивка увеличивает длину: любой её результат тем более вне полосы.
        assert!(
            wire.len() + 1 > hi,
            "{class}: набитый пакет обязан остаться вне полосы"
        );
    }

    // Контроль: сам SDU выбран не с потолка — часть Resource'а на проводе
    // остаётся внутри бюджета одного пакета, иначе «нарезка» ничего не решала бы.
    assert!(
        sdu <= min_packet::mtu::ORIGINATOR_WIRE_MAX,
        "SDU {sdu} обязан помещаться в бюджет одного пакета {}",
        min_packet::mtu::ORIGINATOR_WIRE_MAX
    );
}

/// **Замер 7: тик повтора — второй сайт того же класса.**
///
/// `GROUP-BURST-SORTS-RECIPIENTS` был найден на первичном залпе, но тот же
/// признак жил и в `F6 S3`-повторе: неack'нувшему новичку уходил Welcome,
/// неack'нувшему старому члену — Commit. Пакет на адресата там один и был, а
/// вот длины разные — то есть второй различитель работал, пока первый чинили.
///
/// Аудит по классу, а не по сайту: повтор теперь собирается тем же единым
/// пакетом, что и первичный залп (`node_loop`, `retry_burst`), и меряется той
/// же меркой.
#[test]
fn the_retry_pair_no_longer_sorts_its_recipients_either() {
    let inv = real_invite();

    // «До»: пара повтора — ровно те два класса, что строил тик.
    let legacy = legacy_burst_wires(&inv);
    let legacy_retry: Vec<usize> = legacy
        .iter()
        .filter(|(class, _, _)| *class == "welcome→новичок" || *class == "commit→старый")
        .map(|(_, _, w)| w.len())
        .collect();
    assert_eq!(legacy_retry.len(), 2, "пара повтора — два класса");
    println!(
        "повтор до:    {:?} — {} разных длин на {} адресата",
        legacy_retry,
        legacy_retry.iter().collect::<BTreeSet<_>>().len(),
        legacy_retry.len()
    );
    assert_eq!(
        legacy_retry.iter().collect::<BTreeSet<_>>().len(),
        2,
        "контрфакт «до» обязан давать две разные длины — иначе сравнивать не с чем"
    );

    // «После»: обе половины повтора — один и тот же пакет.
    let now: BTreeSet<usize> = burst_wires(&inv).iter().map(|(_, _, w)| w.len()).collect();
    println!("повтор после: {now:?}");
    assert_eq!(
        now.len(),
        1,
        "длины повтора снова различаются ({now:?}) — релей опять читает роль адресата"
    );
}
