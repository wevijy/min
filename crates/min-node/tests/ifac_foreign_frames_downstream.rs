// SPDX-License-Identifier: Apache-2.0
//! `IFAC-NO-SEGMENT-PARSES-FOREIGN-FRAMES` — СТРАЖ закрытой дыры.
//!
//! **Чем файл был.** Замером №2: прибор №1
//! (`min-transport/tests/ifac_foreign_frames.rs`) показал, что 6.93% кадров
//! соседа С IFAC-сегментом разбираются на узле БЕЗ сегмента, и вопрос был —
//! какой путь исполняется дальше в настоящем `node_loop`. Гейт чужого сегмента
//! (`IFAC-NO-SEGMENT-RELAYS-FOREIGN-FRAMES`, `d2ff9ff`) срезал почти всё, но
//! **не всё**: ветка маркера pre-auth стояла ВЫШЕ гейта и была его безусловным
//! обходом для кадров, чей замаскированный первый байт совпал с `0xFF`
//! (≈1 из 256, замер — 55 из 8000). Такие кадры уезжали наверх
//! `PreauthFragment`'ом и попадали в pre-auth сборку.
//!
//! **Что изменилось.** `IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7` увёл маркер на
//! `0x0A` (бита 7 нет) и поставил гейт ПЕРВЫМ. Обхода не осталось: замер на
//! 10 000 кадрах даёт **0 разборов**. Побочно закрыт и вход в pre-auth сборку
//! для чужого мусора — это не было целью лечения и обнаружилось прогоном.
//!
//! Ноль здесь обязан быть отличим от «прибор не исполнился», поэтому рядом
//! стоит положительный контроль: тот же конвейер на СВОИХ кадрах обязан
//! разбирать их все.
//!
//! Прибор — гистограмма `tracing`-событий узла плюс счётчики вызовов
//! транспорта. Он видит ЛЮБУЮ ветку, которая что-нибудь пишет или шлёт, а не
//! только ожидаемую: ноль в нём — это «узел на такой пакет ничего не сделал»,
//! и отличить его от «прибор не исполнился» позволяет маркер-барьер
//! (`PeerConnected` после последнего пакета: `node_loop` разбирает события
//! строго по одному, поэтому его приход = все пакеты дообработаны).
//!
//! Две руки, обе читаются:
//! * `transport.mode = Off` — только диспетчер;
//! * `transport.mode = On`  — диспетчер + `relay_packet`.
//!   Разность рук приписывает ветку релею, а не диспетчеру.

// Печать в stdout/stderr здесь — НАЗНАЧЕНИЕ файла (замерный стенд), а не
// отладочный след. Правило «в библиотеке только tracing» (workspace-линт
// print_stdout) к нему не относится, поэтому снято адресно, а не глобально.
#![allow(clippy::print_stdout, clippy::print_stderr)]

mod common;

use std::collections::BTreeMap;
use std::io;
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, NodeContext, NodeEvent};
use min_packet::{AnnouncePacket, DataPacket, DataTarget};
use min_store::Store;
use min_transport::ifac::{apply_inbound, apply_outbound, IfacContext};
use min_transport::tcp_client::try_parse_packet;
use min_transport::{Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::field::{Field, Visit};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::Layer;

/// Сколько кадров соседа построить. При доле разбора ≈6.9% это ≈690 пакетов,
/// то есть ≈170 на каждую из четырёх комбинаций (target × hop-гейт) — хватает,
/// чтобы ноль в любой из них читался как «ветки нет», а не как «не выпало».
const FRAMES: usize = 10_000;

// ---------------------------------------------------------------- сбор логов

type Histogram = Arc<Mutex<BTreeMap<String, usize>>>;

struct MessageCollector(Histogram);

struct MessageVisitor(Option<String>);

impl Visit for MessageVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = Some(format!("{value:?}"));
        }
    }
}

impl<S: tracing::Subscriber> Layer<S> for MessageCollector {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let mut v = MessageVisitor(None);
        event.record(&mut v);
        let Some(msg) = v.0 else { return };
        let key = format!(
            "[{}] {} :: {}",
            event.metadata().level(),
            event.metadata().target(),
            msg.trim_matches('"')
        );
        *self.0.lock().unwrap().entry(key).or_insert(0) += 1;
    }
}

// ------------------------------------------------------------ мок-транспорт

#[derive(Default, Debug)]
struct Calls {
    broadcast: AtomicUsize,
    broadcast_except: AtomicUsize,
    send_to: AtomicUsize,
}

struct CountingTransport {
    rx: mpsc::Receiver<TransportEvent>,
    calls: Arc<Calls>,
}

impl Transport for CountingTransport {
    async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
        self.calls.broadcast.fetch_add(1, Ordering::Relaxed);
        1
    }
    async fn broadcast_except(&self, _except: TransportAddr, _bytes: Vec<u8>) -> usize {
        self.calls.broadcast_except.fetch_add(1, Ordering::Relaxed);
        1
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> io::Result<()> {
        self.calls.send_to.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }
}

// --------------------------------------------------------------- сцена

/// Кадр соседа С сегментом, уже прошедший `apply_outbound`.
fn wrapped_announce(tx_ifac: &IfacContext) -> Vec<u8> {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let raw = AnnouncePacket::build(&id, &dest, [3u8; 10], b"auto-ifac").to_bytes();
    apply_outbound(Some(tx_ifac), &raw).into_owned()
}

/// Сырые байты тех кадров, которые узел БЕЗ сегмента разберёт как пакет.
/// Собираются один раз и переиспользуются обеими руками (пакет не `Clone`,
/// байты — да), поэтому обе руки видят ОДНУ сцену.
fn parsable_foreign_frames(frames: usize) -> (usize, Vec<Vec<u8>>) {
    let theirs = IfacContext::new(Some("alpha"), Some("pw"), 16);
    let mut out = Vec::new();
    for _ in 0..frames {
        let framed = wrapped_announce(&theirs);
        let raw = apply_inbound(None, framed).expect("без своего сегмента байты идут как есть");
        if try_parse_packet(&raw).is_some() {
            out.push(raw);
        }
    }
    (frames, out)
}

/// Положительный контроль прибора: СВОИ кадры через тот же конвейер.
///
/// Строится тем же `wrapped_announce`, но БЕЗ чужого сегмента, поэтому байты
/// идут как есть и обязаны разбираться все до одного.
fn own_frames_that_parse(frames: usize) -> usize {
    let mut parsed = 0usize;
    for _ in 0..frames {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let raw = AnnouncePacket::build(&id, &dest, [3u8; 10], b"auto-ifac").to_bytes();
        let passed = apply_inbound(None, raw).expect("без сегмента байты идут как есть");
        if try_parse_packet(&passed).is_some() {
            parsed += 1;
        }
    }
    parsed
}

/// Из чего состоит сцена. Печатается, чтобы счёт веток ниже сходился без
/// остатка, а не «примерно».
fn classify(raws: &[Vec<u8>]) -> BTreeMap<&'static str, usize> {
    let mut m: BTreeMap<&'static str, usize> = BTreeMap::new();
    for raw in raws {
        let pkt = try_parse_packet(raw).expect("байты уже разбирались");
        let key = match pkt {
            min_transport::IncomingPacket::Announce(_) => "Announce",
            min_transport::IncomingPacket::PathRequest(_) => "PathRequest",
            min_transport::IncomingPacket::LinkRequest(_) => "LinkRequest",
            min_transport::IncomingPacket::LinkProof(_) => "LinkProof",
            min_transport::IncomingPacket::Proof(_) => "Proof",
            min_transport::IncomingPacket::PreauthFragment(_) => "PreauthFragment",
            min_transport::IncomingPacket::Data(d) => {
                let link = matches!(d.target, DataTarget::Link(_));
                let relayable = d.hops < 128;
                match (link, relayable) {
                    (true, true) => "Data target=Link   hops<MAX",
                    (true, false) => "Data target=Link   hops>=MAX",
                    (false, true) => "Data target=Single hops<MAX",
                    (false, false) => "Data target=Single hops>=MAX",
                }
            }
        };
        *m.entry(key).or_insert(0) += 1;
    }
    m
}

struct ArmOutcome {
    hist: BTreeMap<String, usize>,
    calls: Arc<Calls>,
    fed: usize,
}

/// Прогнать `raws` через настоящий `node_loop` при заданном режиме релея.
///
/// Возвращает гистограмму логов узла и счётчики транспорта. **Падает**, если
/// маркер-барьер не пришёл: без него нули в гистограмме означали бы «прибор не
/// исполнился», и читать их было бы нельзя.
async fn run_arm(raws: &[Vec<u8>], mode: TransportMode, hist: Histogram) -> ArmOutcome {
    hist.lock().unwrap().clear();

    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let control_dest = my_lxmf_dest.hash;
    let store = Store::open_in_memory().expect("in-memory store");

    let mut config = Config::default();
    config.transport.mode = mode;
    // Собственный announce-тик не должен шуметь в гистограмме чаще, чем раз
    // за прогон, и не должен конкурировать за очередь.
    config.announce.self_interval_secs = 3600;

    let cancel = CancellationToken::new();
    let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(1024);
    let (transport_tx, transport_rx) = mpsc::channel::<TransportEvent>(16);
    let calls = Arc::new(Calls::default());

    let transport = CountingTransport {
        rx: transport_rx,
        calls: Arc::clone(&calls),
    };

    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "ifac-foreign".to_string(),
        me,
        my_lxmf_dest,
        my_propagation_dest: None,
        store,
        seconds: 0,
        config,
        events_tx: Some(min_node::EventSink::test(events_tx)),
        shutdown: Some(cancel.clone()),
        commands: None,
    };

    let join = tokio::spawn(async move { node_loop(transport, ctx).await });

    let from = TransportAddr::Udp {
        addr: "fe80::1".parse::<Ipv6Addr>().unwrap(),
        scope_id: 1,
    };

    let mut fed = 0usize;
    for raw in raws {
        let packet = try_parse_packet(raw).expect("байты уже разбирались");
        transport_tx
            .send(TransportEvent::Packet {
                from,
                packet: Box::new(packet),
            })
            .await
            .expect("node_loop жив");
        fed += 1;
    }

    // ПОЛОЖИТЕЛЬНЫЙ КОНТРОЛЬ. Тот же путь диспетчера (`node.rs:7435` →
    // `handlers::handle_incoming_data`), но пакет адресован НАМ. Если бы
    // молчание на 307 чужих Single-пакетах означало «диспетчер туда не
    // ходит», этот кадр молчал бы тоже. Он обязан породить строку изнутри
    // `handle_incoming_data` — тогда молчание остальных приписывается
    // адресному гейту (`handlers.rs:396-398`), а не мёртвому прибору.
    let control = DataPacket::new(control_dest, vec![0x5Au8; 160], 0);
    transport_tx
        .send(TransportEvent::Packet {
            from,
            packet: Box::new(min_transport::IncomingPacket::Data(control)),
        })
        .await
        .expect("node_loop жив");

    // Маркер-барьер: `node_loop` разбирает события по одному, поэтому его
    // приход означает, что ВСЕ пакеты выше уже дообработаны.
    transport_tx
        .send(TransportEvent::PeerConnected(from))
        .await
        .expect("node_loop жив");

    let barrier = tokio::time::timeout(Duration::from_secs(60), async {
        while let Some(ev) = events_rx.recv().await {
            if matches!(ev, NodeEvent::PeerConnected { .. }) {
                return true;
            }
        }
        false
    })
    .await;
    assert!(
        matches!(barrier, Ok(true)),
        "маркер-барьер не дошёл ({barrier:?}): узел НЕ дообработал {fed} пакетов, \
         и нули в гистограмме читать нельзя"
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;

    let snapshot = hist.lock().unwrap().clone();
    ArmOutcome {
        hist: snapshot,
        calls,
        fed,
    }
}

fn dump(title: &str, arm: &ArmOutcome) {
    println!("\n=== {title} ===");
    println!("пакетов скормлено узлу : {}", arm.fed);
    println!(
        "transport.broadcast        : {}",
        arm.calls.broadcast.load(Ordering::Relaxed)
    );
    println!(
        "transport.broadcast_except : {}",
        arm.calls.broadcast_except.load(Ordering::Relaxed)
    );
    println!(
        "transport.send_to          : {}",
        arm.calls.send_to.load(Ordering::Relaxed)
    );
    println!("-- лог узла (событие: сколько раз) --");
    for (k, v) in &arm.hist {
        println!("{v:>6}  {k}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_foreign_ifac_frame_reaches_the_parser_any_more() {
    let hist: Histogram = Arc::new(Mutex::new(BTreeMap::new()));
    let subscriber = tracing_subscriber::registry()
        .with(MessageCollector(Arc::clone(&hist)))
        .with(tracing_subscriber::filter::LevelFilter::TRACE);
    tracing::subscriber::set_global_default(subscriber).expect("один сборщик на бинарь");

    let (fed_frames, raws) = parsable_foreign_frames(FRAMES);
    println!("== сцена ==");
    println!("кадров соседа построено : {fed_frames}");
    println!(
        "из них разобралось       : {} ({:.2}%)",
        raws.len(),
        100.0 * raws.len() as f64 / fed_frames as f64
    );
    // Положительный контроль: тот же `apply_inbound(None, …)` + тот же
    // `try_parse_packet` на СВОИХ кадрах. Без него ноль выше неотличим от
    // «сцена ничего не построила» или «парсер сломан».
    let control = own_frames_that_parse(64);
    println!("контроль (свои кадры)    : {control} из 64 разобралось");
    assert_eq!(
        control, 64,
        "ПРИБОР СЛОМАН: свои же кадры не разбираются ({control} из 64) — \
         ноль на чужих кадрах ничего не значит"
    );

    // Руки Off/On существуют затем, чтобы при РЕГРЕССЕ отчёт называл ветку —
    // диспетчер это или релей. В норме кормить их нечем, и гонять их вхолостую
    // значило бы держать в гейте полторы минуты ради нулей. Порядок такой:
    // сначала диагностика, потом вердикт, — иначе стенд стал бы мёртвым кодом,
    // который сам себя не проверит.
    if raws.is_empty() {
        println!("\nдо узла не доходит ни один чужой кадр — диагностировать нечего");
    } else {
        println!("\n⚠️ РЕГРЕСС: гоняю руки, чтобы назвать ветку");

        println!("-- состав сцены --");
        for (k, v) in classify(&raws) {
            println!("{v:>6}  {k}");
        }

        let off = run_arm(&raws, TransportMode::Off, Arc::clone(&hist)).await;
        dump("рука A: transport.mode = Off (только диспетчер)", &off);

        let on = run_arm(&raws, TransportMode::On, Arc::clone(&hist)).await;
        dump(
            "рука B: transport.mode = On (диспетчер + relay_packet)",
            &on,
        );

        println!("\n=== разность рук (ветки, принадлежащие релею) ===");
        for (k, v) in &on.hist {
            let base = off.hist.get(k).copied().unwrap_or(0);
            if *v > base {
                println!("{:>6}  {k}", *v - base);
            }
        }
        for (k, v) in &off.hist {
            if !on.hist.contains_key(k) {
                println!("{:>6}  ТОЛЬКО В Off: {k}", v);
            }
        }
    }

    assert!(
        raws.is_empty(),
        "чужие кадры снова доходят до разбора ({} из {fed_frames}) — это регресс: \
         ветка маркера опять обходит гейт чужого сегмента",
        raws.len()
    );
}
