// SPDX-License-Identifier: Apache-2.0
//! Общие помощники интеграционных тестов `min-node`.
//!
//! Модуль подключается в каждый тест-бинарь через `mod common;`. Именно
//! `common/mod.rs`, а не свободный `common.rs`: интеграционные тесты —
//! отдельные бинари, и файл верхнего уровня в `tests/` cargo собрал бы как
//! ещё один тест-таргет (пустой, но с собственным прогоном).
//!
//! `dead_code` здесь глушится осознанно и по построению, а не «чтобы не
//! мешало»: модуль включается целиком в 33 бинаря, каждый берёт из него
//! своё, и «не используется В ЭТОМ бинаре» — не признак мёртвого кода.

#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Каталог под БД одного узла сцены. Путь уникален БЕЗУСЛОВНО.
///
/// `TEST-TMPDB-TAG-IS-ROLE-NOT-ARM`. Раньше эта функция была скопирована в
/// каждый тест-файл, и различителем пути служила роль узла (`"a"`/`"b"`) плюс
/// `pid` и `now_ms`. Обе руки одной сцены живут в ОДНОМ процессе и стартуют
/// параллельно: `pid` у них общий, а `now_ms` совпадает, стоит машине быть
/// занятой. Путь совпал ⇒ БД одна на двоих ⇒ вторая рука падает на
/// `UNIQUE constraint failed: outbox.send_id` (`send_id` в сценах —
/// фиксированный литерал). Замерено на `propagation_upload_reject_e2e`:
/// 0 падений из 4 прогонов без соседнего тест-бинарника и 2 из 3 с ним.
///
/// Лечение — не «добавить тег руки»: это снова рассуждение о том, совпадут ли
/// значения, и оно держится на догадливости автора следующего теста.
/// Уникальность здесь обеспечена конструкцией:
///
/// * `SEQ` — счётчик, уникальный внутри процесса; две руки одной сцены
///   получают разные каталоги независимо от часов и тегов;
/// * `pid` — разводит параллельные тест-бинари;
/// * имя тест-крейта (`CARGO_CRATE_NAME`) — разводит сцены между собой и
///   сохраняет то, ради чего в копиях писали префикс вручную: по каталогу
///   видно, чей он. Берётся автоматически, поэтому разъехаться с именем файла
///   не может;
/// * `now_ms` — разводит ПОВТОРНЫЕ прогоны: `pid` система переиспользует, и
///   без часов новый прогон мог бы попасть в каталог, оставшийся от старого.
///
/// Последний довод всё же вероятностный, поэтому он не единственная защита:
/// совпадение проверяется явно и падает громко. Молча войти в чужой каталог
/// хуже, чем не запуститься.
pub fn tmp_db(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    // Подмести вчерашнее — один раз на процесс, на входе, а не на выходе.
    // Точка выбрана потому, что она единственная общая у всех 39 тест-бинарей;
    // на выходе такой точки нет и быть не может (см. `TMP_LEFTOVER_TTL`).
    static SWEPT: std::sync::Once = std::sync::Once::new();
    SWEPT.call_once(|| {
        let cutoff = std::time::SystemTime::now() - TMP_LEFTOVER_TTL;
        sweep_stale_scene_dirs(&std::env::temp_dir(), cutoff);
    });
    let dir = std::env::temp_dir().join(format!(
        "min-{}-{tag}-{}-{}-{}",
        env!("CARGO_CRATE_NAME"),
        std::process::id(),
        min_store::now_ms(),
        SEQ.fetch_add(1, Ordering::Relaxed),
    ));
    assert!(
        !dir.exists(),
        "каталог теста уже существует: {} — путь не уникален, \
         две руки сцены разделили бы одну БД",
        dir.display()
    );
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("messages.db")
}

/// Потолок ожидания одного этапа сценария (`wait_for`).
///
/// `TEST-TIMEOUT-LITERALS-84`: это число стояло голым литералом
/// `Duration::from_secs(60)` **86 раз в 14 файлах**, и по коду не было видно
/// ни что это один и тот же предохранитель, ни какой у него запас. Разбор
/// ниже существовал ровно в одной копии (`group_5node_scale.rs`); теперь он
/// один на все сцены — вместе с самим числом.
///
/// **Откуда 60 с.** Число историческое — выбрано «с запасом» ещё когда весь
/// тест стоил ~4 с, и до 2026-08 ни разу не пересматривалось. Его нельзя
/// читать как «этап обязан уложиться в минуту»: это предохранитель от
/// зависания, а не бюджет. Реальный бюджет — время всего теста, и оно
/// измерено:
///
/// | режим | wall теста |
/// |---|---|
/// | тихая машина | 2.7 с |
/// | 1 ядро + 6 конкурентов (7-кратная переподписка) | 34–46 с |
/// | то же + debug-`opt-level` на крипто-зависимостях | 6.8 с |
///
/// Диапазон голодающей руки — три разные сцены по фоновой нагрузке, медианы
/// 3–4 повторов каждая (`docs/e2e-convergence.md` §8.3, §8.4). Голодающая
/// рука между сценами не воспроизводится, тихая — воспроизводится до 0.06 с.
/// Профильная строфа живёт в корневом `Cargo.toml`; там же замер, почему она
/// адресная, а не `"*"`.
///
/// **Менять нельзя вслепую.** Если тест начал упираться в этот потолок —
/// это регрессия сходимости либо голодание по процессору (см.
/// `docs/e2e-convergence.md`), и чинить надо причину. Поднятие потолка
/// прячет и дефект, и следующую регрессию — ровно тот исход, из-за которого
/// задача `E2E-DEBUG-CPU-CLIFF` и заведена. Теперь такое поднятие ещё и
/// общее для всех сцен разом — тем более не вслепую.
pub const E2E_STAGE_TIMEOUT: Duration = Duration::from_secs(60);

/// Сколько ждём выхода узловых петель после `cancel()`.
///
/// `E2E-5NODE-UNBOUNDED-JOIN`: в `group_5node_scale` финальный
/// `tokio::join!(ja, jb, jc, jd, je)` стоял БЕЗ потолка. Пока петли выходят —
/// разницы нет; в тот день, когда одна из них перестанет реагировать на
/// `cancel()`, тест не упадёт с диагнозом, а повиснет до потолка всего
/// прогона — то есть самый интересный дефект превратится в «CI завис».
/// Остальные сцены давно ждут выхода под `timeout`; здесь то же число.
pub const E2E_SHUTDOWN_WAIT: Duration = Duration::from_secs(5);

/// Убрать каталоги сцены после УСПЕШНОГО прогона.
///
/// Каталоги под БД никто не удалял, и в `/tmp` копились остатки каждого
/// прогона (на этой машине их нашлось несколько десятков по ~1 МБ). Это не
/// только мусор: `/tmp` здесь — tmpfs, то есть остатки занимают оперативную
/// память до перезагрузки.
///
/// Зовётся ЯВНО и только на успешном пути. Автоматической уборки по `Drop`
/// тут намеренно нет: каталог упавшей сцены — улика (в нём лежит БД с тем
/// состоянием, на котором тест сломался), и стирать её ради чистоты значит
/// менять отладку на опрятность.
///
/// Удаляем узко и с проверкой: только каталог внутри `temp_dir()`, только с
/// нашим префиксом. Всё остальное игнорируем молча — уборка не имеет права
/// ронять зелёный тест, но и права стереть чужое у неё тоже нет.
pub fn discard_scene_dirs(db_paths: &[PathBuf]) {
    let tmp = std::env::temp_dir();
    for db in db_paths {
        let Some(dir) = db.parent() else { continue };
        let ours = dir.starts_with(&tmp)
            && dir
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("min-"));
        if ours {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// Сколько остатки живут до подметания. Ровно сутки, и число это не круглое
/// «на всякий случай».
///
/// `TEST-TMPDIR-LEFTOVERS`: явную уборку выше зовут **2 сцены из 39**
/// (`grep -rn discard_scene_dirs crates/min-node/tests`), и разнести её по
/// остальным 37 механически нельзя — часть читает БД ПОСЛЕ остановки узлов,
/// поэтому вызов обязан стоять после чтения, а не после `join`. Отсюда вторая
/// половина: то, что явная уборка не забрала, забирается по возрасту.
///
/// Сутки — потому что уборка ПО ВОЗРАСТУ обязана не столкнуться с правилом
/// «каталог упавшей сцены — улика». Улику читают в тот же заход, а не через
/// день; при замеренной выработке 524 МБ в сутки (2132 каталога в `/tmp`
/// 2026-09-01, все с сегодняшней меткой `now_ms` в имени) суточная отсечка
/// держит tmpfs в пределах ~0.5 ГБ из 16 ГБ вместо неограниченного роста.
/// Заодно она делает неважной тонкость с mtime каталога: он не обновляется
/// при записи в лежащий внутри файл, но ни одна сцена не живёт сутки.
pub const TMP_LEFTOVER_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Подмести остатки прошлых прогонов в `root`: всё наше, что старше
/// `older_than`. Возвращает **число убранных входов** — не «получилось ли»:
/// ноль без счётчика значит «не видно», а не «нечего было убирать».
///
/// Отсечка передаётся аргументом, а не берётся из часов внутри, чтобы у
/// сборщика была сцена: тест двигает границу, а не системное время.
///
/// Две половины, и обе несущие. **Префикс** — что вообще наше (`min-`; его
/// носят и каталоги сцен `min-node`, и файлы `min-store-sec9-*.db`, и
/// `min-ffi-*`). **Возраст** — что уже мертво. Знающий только префикс стёр бы
/// живую сцену соседнего бинаря, знающий только возраст — чужой
/// `systemd-private-*`.
///
/// Ошибки игнорируются молча и поодиночке: уборка не имеет права уронить
/// зелёный тест, а вход, который в этот момент удаляет соседний процесс, —
/// нормальное состояние, а не отказ.
pub fn sweep_stale_scene_dirs(root: &std::path::Path, older_than: std::time::SystemTime) -> usize {
    let Ok(entries) = std::fs::read_dir(root) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_str().is_some_and(|n| n.starts_with("min-")) {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        let Ok(modified) = meta.modified() else {
            continue;
        };
        if modified >= older_than {
            continue;
        }
        let path = entry.path();
        let gone = if meta.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        if gone.is_ok() {
            removed += 1;
        }
    }
    removed
}

/// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: в этих сценах человек говорит
/// «да».
///
/// Приглашение, которое никто не пиннул, узел больше не принимает молча — он
/// заводит строку вопроса и ждёт ответа (`NodeEvent::GroupInviteOffered`).
/// Сцены ниже про провод и про состояние группы, а не про согласие, поэтому
/// их коллектор отвечает «да» за пользователя. Само согласие меряется
/// отдельно, в `group_unpinned_invite_consent.rs`, и здесь не дублируется.
///
/// Встаёт между событийным каналом узла и сценой: события передаёт
/// как есть, а на вопрос по дороге отвечает «да».
///
/// Прослойка, а не правка каждого `wait_for`: сцена продолжает читать тот же
/// `Receiver` и про вопрос ничего не знает. Узлу при этом нужен командный
/// канал — ответ едет обычной командой `AnswerGroupInvite`, тем же путём,
/// каким его шлёт UI.
pub fn events_answering_invites(
    mut from_node: tokio::sync::mpsc::Receiver<min_node::NodeEvent>,
    cmd_tx: tokio::sync::mpsc::Sender<min_node::NodeCommand>,
) -> tokio::sync::mpsc::Receiver<min_node::NodeEvent> {
    let (tx, rx) = tokio::sync::mpsc::channel(256);
    tokio::spawn(async move {
        while let Some(ev) = from_node.recv().await {
            if let min_node::NodeEvent::GroupInviteOffered { sender, .. } = &ev {
                let _ = cmd_tx
                    .send(min_node::NodeCommand::AnswerGroupInvite {
                        sender: *sender,
                        accept: true,
                    })
                    .await;
            }
            if tx.send(ev).await.is_err() {
                break;
            }
        }
    });
    rx
}

/// TASK-170 §8: the seed of a scene's pair from `from` to `to`, both LXMF
/// delivery addresses. Since step 6 a send reaches a peer only under a pair;
/// a scene about something else pairs its nodes up front, as after a
/// transfer and its ack, with a seed both sides derive from the two
/// addresses. Not secret: a test fixture.
pub fn scene_pair_seed(
    from: &[u8; min_identity::ADDRESS_LEN],
    to: &[u8; min_identity::ADDRESS_LEN],
) -> zeroize::Zeroizing<[u8; min_crypto::pair_envelope::PAIR_SEED_LEN]> {
    let mut seed = zeroize::Zeroizing::new([0u8; min_crypto::pair_envelope::PAIR_SEED_LEN]);
    seed[..16].copy_from_slice(&from[..16]);
    seed[16..].copy_from_slice(&to[..16]);
    seed
}

/// A registry holding an inbound scene pair ([`scene_pair_seed`]) from each
/// of `senders` to `me`, as after their transfers.
pub fn scene_inbound_pairs(
    me: &min_identity::PrivateIdentity,
    senders: &[[u8; min_identity::ADDRESS_LEN]],
) -> min_ratchet::pair_registry::PairRegistry {
    let mut pairs = min_ratchet::pair_registry::PairRegistry::default();
    for sender in senders {
        hold_scene_pair(&mut pairs, &me.public(), sender);
    }
    pairs
}

/// Adds to `pairs` the inbound scene pair from `sender` to `me`.
pub fn hold_scene_pair(
    pairs: &mut min_ratchet::pair_registry::PairRegistry,
    me: &min_identity::PublicIdentity,
    sender: &[u8; min_identity::ADDRESS_LEN],
) {
    pairs.accept_inbound(
        min_ratchet::pair_registry::InboundPair {
            sender: *sender,
            seed: scene_pair_seed(sender, &lxmf_delivery(me)),
            established_at: 0,
            expires_at: u64::MAX,
            trust: min_ratchet::pair_registry::SenderTrust::Contact,
            last_used: 0,
        },
        0,
    );
}

/// `plaintext` from `from` as a single packet to `recipient`'s delivery
/// address, sealed under their scene pair ([`scene_pair_seed`]).
pub fn seal_under_scene_pair(
    recipient: &min_identity::PublicIdentity,
    from: &[u8; min_identity::ADDRESS_LEN],
    plaintext: &[u8],
) -> min_packet::DataPacket {
    let to = lxmf_delivery(recipient);
    let token = min_crypto::pair_envelope::seal(recipient, &scene_pair_seed(from, &to), plaintext);
    min_packet::DataPacket::new(to, token, min_packet::CONTEXT_NONE)
}

/// The LXMF delivery address of `public`.
pub fn lxmf_delivery(public: &min_identity::PublicIdentity) -> [u8; min_identity::ADDRESS_LEN] {
    min_identity::Destination::single_input(public, "lxmf", &["delivery"])
        .expect("lxmf destination")
        .hash
}

/// `me`'s registry with a confirmed pair ([`scene_pair_seed`]) to every
/// destination in `path`, established now by the wall clock.
pub fn scene_pairs(
    me: &min_identity::PrivateIdentity,
    path: &min_path::PathTable,
) -> min_ratchet::pair_registry::PairRegistry {
    let my_dest = lxmf_delivery(&me.public());
    let now_secs = u64::try_from(min_store::now_ms() / 1000).expect("clock after 1970");
    let mut pairs = min_ratchet::pair_registry::PairRegistry::default();
    for (dest, _) in path.destinations() {
        let seed = scene_pair_seed(&my_dest, dest);
        pairs.start_outbound(
            *dest,
            min_ratchet::pair_registry::OutboundPair {
                seed: seed.clone(),
                established_at: now_secs,
                expires_at: u64::MAX,
                confirmed: false,
            },
        );
        assert!(
            pairs.confirm_outbound(dest, &min_crypto::pair_envelope::pair_ack(&seed)),
            "the ack names the pair just started"
        );
    }
    pairs
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: свести broadcast-кадры к
/// СООБЩЕНИЯМ.
///
/// Групповая мета за `min_packet::mtu::ORIGINATOR_WIRE_MAX` уходит нарезкой
/// (`min:group_meta_frag`), поэтому «сколько кадров» перестало отвечать на
/// вопрос «сколько сообщений»: один Welcome — это 10–24 кадра. Функция
/// расшифровывает кадры ключом получателя, склеивает нарезку по
/// `(source_hash, blob_id)` и отдаёт по одному исходному signed-wire на
/// сообщение, в порядке завершения.
///
/// Что она НЕ прячет, и это её главное свойство: незавершённая нарезка не
/// отдаётся вовсе. У теста, ожидавшего сообщение, счёт станет нулевым, а не
/// «почти единицей» — потерянный фрагмент обязан краснеть, потому что в
/// продакшне он хоронит сообщение целиком.
///
/// Кадры, не расшифровываемые этим ключом (адресованные другому получателю),
/// пропускаются молча — сцена вправе слать нескольким. Кадры запечатаны
/// парой сцены от `sender` ([`scene_pairs`]).
pub fn group_meta_messages(
    frames: &[Vec<u8>],
    recipient: &min_identity::PrivateIdentity,
    sender: &min_identity::PublicIdentity,
) -> Vec<Vec<u8>> {
    use std::collections::{BTreeMap, HashMap};

    type FragKey = (
        [u8; min_identity::ADDRESS_LEN],
        [u8; min_lxmf::GROUP_META_FRAG_ID_LEN],
    );
    let mut bufs: HashMap<FragKey, (u16, BTreeMap<u16, Vec<u8>>)> = HashMap::new();
    let mut out: Vec<Vec<u8>> = Vec::new();
    let seed = scene_pair_seed(&lxmf_delivery(sender), &lxmf_delivery(&recipient.public()));
    let id = min_crypto::pair_envelope::pair_id(&seed);

    for frame in frames {
        let Ok(dp) = min_packet::DataPacket::from_bytes(frame) else {
            continue;
        };
        let Ok(opened) = min_crypto::pair_envelope::open(recipient, &dp.encrypted_token, |held| {
            (*held == id).then(|| seed.clone())
        }) else {
            continue;
        };
        let wire = opened.plaintext;
        let Ok(parsed) = min_lxmf::parse(&wire) else {
            continue;
        };
        let Some(frag) = parsed.group_meta_frag else {
            out.push(wire);
            continue;
        };
        let key: FragKey = (parsed.source_hash, frag.blob_id);
        let slot = bufs.entry(key).or_insert((frag.total, BTreeMap::new()));
        if slot.0 != frag.total {
            continue;
        }
        slot.1.insert(frag.index, frag.chunk.clone());
        // Последняя часть нарезки из трёх и более — паритет, а не данные.
        // Правило берётся у продукта, а не пересчитывается здесь: копии уже
        // расходились. Потерянную часть этот сборщик по паритету НЕ чинит —
        // намеренно, иначе потеря в тесте перестала бы краснеть.
        let n_data = min_node::group_session::data_parts(slot.0);
        if (0..n_data).all(|i| slot.1.contains_key(&(i as u16))) {
            let (_, chunks) = bufs.remove(&key).expect("только что вставлен");
            out.push(
                chunks
                    .into_iter()
                    .filter(|(index, _)| (*index as usize) < n_data)
                    .flat_map(|(_, chunk)| chunk)
                    .collect(),
            );
        }
    }
    out
}
