//! `BleTransportHandle` — channel-driven `Transport` для BLE (Шаг 6 S2).
//!
//! BLE-радио живёт на Kotlin-стороне (S3 FFI / `MockBleTransport`) —
//! Rust сокеты не открывает (arch-final.md:54). Handle питается
//! каналами: радио → [`BleInbound`] (peer connect/disc, raw GATT-чанк);
//! `send` → [`BleOutbound`] (чанк на пира) → радио драйнит.
//!
//! Зеркало `AutoInterfaceHandle`: mpsc + фоновая converter-task +
//! `peers`-cache. Identity-keyed (D2 — пир = 16B identity-hash, НЕ
//! MAC). Фрагментация = S1 [`crate::ble::fragment`].

use min_identity::ADDRESS_LEN;
use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, RwLock};
use tokio::task::JoinHandle;
use tracing::trace;

use crate::ble::fragment::{BleFragmenter, BleReassembler};
use crate::tcp_client::try_parse_packet;
use crate::transport::{Transport, TransportAddr, TransportEvent, SEND_ENQUEUE_TIMEOUT};

/// Дефолтный GATT MTU (ble-reticulum `BLEFragmenter.__init__(mtu=185)`);
/// per-peer negotiated MTU передаётся в [`BleInbound::PeerConnected`].
pub const DEFAULT_BLE_MTU: u16 = 185;

/// Период `sweep`'а незавершённых reassembly-буферов (C3 TTL-очистка).
/// Меньше `fragment::PARTIAL_BUFFER_TTL` ⇒ протухший буфер выселяется
/// максимум через один интервал после истечения TTL.
const BLE_REASM_SWEEP_INTERVAL: Duration = Duration::from_secs(15);

/// Событие/данные ОТ радио (Kotlin/Mock) В handle.
#[derive(Debug)]
pub enum BleInbound {
    /// Пир подключён, GATT-MTU согласован (D2: peer = identity-hash).
    PeerConnected { peer: [u8; ADDRESS_LEN], mtu: u16 },
    /// Пир отключён (все его адреса; identity-level — D2).
    PeerDisconnected { peer: [u8; ADDRESS_LEN] },
    /// Сырой GATT-чанк (после identity-handshake; peer уже известен).
    Chunk {
        from: [u8; ADDRESS_LEN],
        chunk: Vec<u8>,
    },
}

/// Один outbound-чанк ОТ handle К радио (конкретному пиру).
#[derive(Debug, Clone)]
pub struct BleOutbound {
    pub to: [u8; ADDRESS_LEN],
    pub chunk: Vec<u8>,
}

/// Сторона радио: S3 FFI / `MockBleTransport` держат это, чтобы
/// кормить inbound и драйнить outbound.
pub struct BleRadioPort {
    pub inbound_tx: mpsc::Sender<BleInbound>,
    pub outbound_rx: mpsc::Receiver<BleOutbound>,
}

/// identity-hash → negotiated GATT-MTU.
type BlePeers = Arc<RwLock<HashMap<[u8; ADDRESS_LEN], u16>>>;

/// Handle для `node_loop` (через `Iface::Ble`). Send-методы фрагментят
/// и пушат в outbound; `recv` сливает peer/packet-события.
pub struct BleTransportHandle {
    events: mpsc::Receiver<TransportEvent>,
    peers: BlePeers,
    outbound_tx: mpsc::Sender<BleOutbound>,
    _converter_task: JoinHandle<()>,
}

/// Запустить BLE-транспорт. Возвращает `(handle для node_loop,
/// radio-port для S3/Mock)`. Converter-task реассемблит чанки →
/// `try_parse_packet` → `TransportEvent` (зеркало `data::recv_loop`).
pub fn start_ble_transport() -> (BleTransportHandle, BleRadioPort) {
    let (inbound_tx, mut inbound_rx) = mpsc::channel::<BleInbound>(64);
    let (outbound_tx, outbound_rx) = mpsc::channel::<BleOutbound>(64);
    let (events_tx, events_rx) = mpsc::channel::<TransportEvent>(64);
    let peers: BlePeers = Arc::new(RwLock::new(HashMap::new()));
    let peers_conv = Arc::clone(&peers);

    let converter_task = tokio::spawn(async move {
        let mut reasm = BleReassembler::new();
        let mut sweep_tick = tokio::time::interval(BLE_REASM_SWEEP_INTERVAL);
        sweep_tick.tick().await; // пропустить немедленный тик (буферов нет)
        loop {
            let ev = tokio::select! {
                maybe_ev = inbound_rx.recv() => match maybe_ev {
                    Some(ev) => ev,
                    None => break,
                },
                _ = sweep_tick.tick() => {
                    // C3: выселить незавершённые partial-буферы старше TTL,
                    // не дожидаясь PeerDisconnected (slow-drip DoS).
                    reasm.sweep(Instant::now());
                    continue;
                }
            };
            match ev {
                BleInbound::PeerConnected { peer, mtu } => {
                    peers_conv.write().await.insert(peer, mtu);
                    if events_tx
                        .send(TransportEvent::PeerConnected(TransportAddr::Ble(peer)))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                BleInbound::PeerDisconnected { peer } => {
                    peers_conv.write().await.remove(&peer);
                    // SEC-2: чистим partial-фрагменты дисконнект-нутого
                    // пира, иначе `reasm.buffers` копит мусор для давно
                    // ушедших peer'ов (memory leak).
                    reasm.clear_peer(peer);
                    if events_tx
                        .send(TransportEvent::PeerDisconnected(TransportAddr::Ble(peer)))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                BleInbound::Chunk { from, chunk } => match reasm.receive_fragment(&chunk, from) {
                    Ok(Some(packet)) => match try_parse_packet(&packet) {
                        Some(ip) => {
                            if events_tx
                                .send(TransportEvent::Packet {
                                    from: TransportAddr::Ble(from),
                                    packet: Box::new(ip),
                                })
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        None => {
                            trace!(len = packet.len(), "ble: unparseable packet dropped")
                        }
                    },
                    Ok(None) => {}
                    Err(e) => trace!(error = %e, "ble: bad fragment dropped"),
                },
            }
        }
    });

    (
        BleTransportHandle {
            events: events_rx,
            peers,
            outbound_tx,
            _converter_task: converter_task,
        },
        BleRadioPort {
            inbound_tx,
            outbound_rx,
        },
    )
}

impl BleTransportHandle {
    /// Сколько BLE-пиров подключено.
    pub async fn peer_count(&self) -> usize {
        self.peers.read().await.len()
    }

    /// Фрагментировать пакет под MTU пира и запушить чанки в outbound.
    /// `false` = outbound-канал закрыт (радио отвалилось) либо ожидание
    /// места превысило [`SEND_ENQUEUE_TIMEOUT`].
    ///
    /// Адресный путь. Потолок обязателен: `outbound_rx` драйнит Kotlin-радио,
    /// и если оно перестало забирать, неограниченный `send().await` вешал
    /// `node_loop` целиком (`F12-TX-STALL-UNBOUNDED-AWAIT`, тот же класс,
    /// что `tcp_client`/`tcp_server`).
    async fn send_packet_to(&self, peer: [u8; ADDRESS_LEN], mtu: u16, bytes: &[u8]) -> bool {
        for chunk in BleFragmenter::new(mtu).fragment_packet(bytes) {
            let enqueued = tokio::time::timeout(
                SEND_ENQUEUE_TIMEOUT,
                self.outbound_tx.send(BleOutbound { to: peer, chunk }),
            )
            .await;
            match enqueued {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return false,
                Err(_) => {
                    trace!("ble: outbound-очередь не сливается — пакет дропнут");
                    return false;
                }
            }
        }
        true
    }

    /// Best-effort вариант для broadcast'а: ждать writer'а нельзя вовсе.
    ///
    /// Атомарность по пакету: сначала проверяем, что свободных мест хватит
    /// на ВСЕ фрагменты, и только потом пушим. Иначе полупосланный пакет
    /// оставил бы у пира недособранный буфер (`BleReassembler` ключует по
    /// `(sender, total)`, и следующий пакет того же `total` конфликтовал бы
    /// с хвостом предыдущего).
    fn try_send_packet_to(&self, peer: [u8; ADDRESS_LEN], mtu: u16, bytes: &[u8]) -> bool {
        let chunks = BleFragmenter::new(mtu).fragment_packet(bytes);
        if self.outbound_tx.capacity() < chunks.len() {
            trace!(
                need = chunks.len(),
                have = self.outbound_tx.capacity(),
                "ble: очередь не вмещает пакет целиком — дроп (broadcast best-effort)"
            );
            return false;
        }
        for chunk in chunks {
            if self
                .outbound_tx
                .try_send(BleOutbound { to: peer, chunk })
                .is_err()
            {
                return false;
            }
        }
        true
    }
}

impl Transport for BleTransportHandle {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        let snapshot: Vec<([u8; ADDRESS_LEN], u16)> = {
            let m = self.peers.read().await;
            m.iter().map(|(p, mtu)| (*p, *mtu)).collect()
        };
        let mut sent = 0;
        for (peer, mtu) in snapshot {
            if self.try_send_packet_to(peer, mtu, &bytes) {
                sent += 1;
            }
        }
        sent
    }

    async fn broadcast_except(&self, except: TransportAddr, bytes: Vec<u8>) -> usize {
        // Ble except → исключаем этого пира; не наш вариант адреса →
        // broadcast всем (корректный relay fan-out на другой iface).
        let except_id = match except {
            TransportAddr::Ble(id) => Some(id),
            _ => None,
        };
        let snapshot: Vec<([u8; ADDRESS_LEN], u16)> = {
            let m = self.peers.read().await;
            m.iter()
                .filter(|(p, _)| Some(**p) != except_id)
                .map(|(p, mtu)| (*p, *mtu))
                .collect()
        };
        let mut sent = 0;
        for (peer, mtu) in snapshot {
            if self.try_send_packet_to(peer, mtu, &bytes) {
                sent += 1;
            }
        }
        sent
    }

    async fn send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        let TransportAddr::Ble(peer) = addr else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "BleTransportHandle поддерживает только Ble-адреса",
            ));
        };
        let mtu = {
            let m = self.peers.read().await;
            *m.get(&peer)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "BLE peer не найден"))?
        };
        if self.send_packet_to(peer, mtu, &bytes).await {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "BLE outbound закрыт",
            ))
        }
    }

    async fn recv(&mut self) -> Option<TransportEvent> {
        self.events.recv().await
    }
}
