//! `MultiTransport` — fan-out обёртка над `Vec<Iface>`.
//!
//! Шаг 6 (S0). `node_loop<T: Transport>` остаётся generic: тесты
//! (`propagation_client`/`propagation_node`/`node_loop_stress`) подают
//! собственные `impl Transport` напрямую — смена сигнатуры на
//! `Vec<Iface>` сломала бы именно эти e2e, т.е. gate
//! wire-нейтральности S0. `MultiTransport` сам `impl Transport` ⇒
//! один `T`, fan-out спрятан внутри, ноль изменений call-сайтов.
//!
//! N=1 ⇒ прозрачный forwarder (wire-нейтрально — доказывается
//! зелёными `attachment_e2e`/`ifac_e2e`/`resource_e2e`/`propagation_*`).

use std::collections::HashMap;
use std::future::{poll_fn, Future};
use std::io;
use std::sync::Mutex;
use std::task::Poll;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::iface::Iface;
use crate::transport::{Transport, TransportAddr, TransportEvent};

/// LRU-потолок таблицы (BLE-rate медленный — память не давит).
const TUNNEL_CAP: usize = 256;
/// TTL записи: дольше — ложные drop'ы легит-трафика; короче — петля
/// успеет дважды. ~30s покрывает relay-RTT гетеро-mesh с запасом.
const TUNNEL_TTL: Duration = Duration::from_secs(30);

/// G9 tunnel-table: anti-loop при гетерогенном relay (BLE↔Wi-Fi).
///
/// Активируется **только при `ifaces.len() ≥ 2`** и **только на
/// relay-пути** (`broadcast_except` — node.rs:499/508/520
/// `prepare_relayed_*`; self-announce идёт через `broadcast` и НЕ
/// дедуплицируется ⇒ легит-ретрансмиты целы). N=1 ⇒ прозрачно
/// (S0-инвариант: Reticulum hop-limit/`broadcast_except(from)`/
/// `our_transport_id` уже анти-loop'ят single-iface).
///
/// Ключ = trunc-16 SHA-256 сырого relay-пакета (Reticulum trunc-hash
/// конвенция). Тот же пакет, прилетевший петлёй ⇒ тот же хеш ⇒ relay
/// подавляется (семантика RNS «transport уже обработал пакет»).
#[derive(Default)]
pub struct TunnelTable {
    seen: HashMap<[u8; 16], Instant>,
}

impl TunnelTable {
    /// `true` ⇒ этот пакет уже релеился в пределах TTL (петля —
    /// не релеить повторно). `false` ⇒ первый раз (записан, релеить).
    fn already_relayed(&mut self, bytes: &[u8]) -> bool {
        let now = Instant::now();
        // prune протухших (дешево при cap=256).
        self.seen.retain(|_, t| now.duration_since(*t) < TUNNEL_TTL);

        let digest = Sha256::digest(bytes);
        let mut key = [0u8; 16];
        key.copy_from_slice(&digest[..16]);

        if self.seen.contains_key(&key) {
            return true;
        }
        if self.seen.len() >= TUNNEL_CAP {
            // вытеснить старейшую запись (LRU по времени вставки).
            if let Some(oldest) = self
                .seen
                .iter()
                .min_by_key(|(_, t)| **t)
                .map(|(k, _)| *k)
            {
                self.seen.remove(&oldest);
            }
        }
        self.seen.insert(key, now);
        false
    }
}

/// Узел держит несколько интерфейсов одновременно (Шаг 6: BLE +
/// AutoInterface). Send-методы fan-out'ят по всем; `recv` сливает
/// события всех `Iface` в один поток (dep-free select_all).
pub struct MultiTransport {
    ifaces: Vec<Iface>,
    /// Round-robin старт для `recv`-poll — иначе `ifaces[0]` голодал
    /// бы остальных под нагрузкой (advisor).
    next: usize,
    /// G9. `Mutex` т.к. `broadcast_except` = `&self` (trait); лочится
    /// КРАТКО (sync hash+check), guard дропается ДО async fan-out —
    /// никакого holding-across-await.
    tunnel: Mutex<TunnelTable>,
}

impl MultiTransport {
    /// # Panics
    /// Если `ifaces` пуст: `recv` на пустом наборе парковался бы
    /// навсегда (`Poll::Pending`) — это lockup, ловим на конструкции,
    /// не в runtime (advisor).
    pub fn new(ifaces: Vec<Iface>) -> Self {
        assert!(
            !ifaces.is_empty(),
            "MultiTransport требует ≥1 Iface (пустой набор → recv-lockup)"
        );
        Self {
            ifaces,
            next: 0,
            tunnel: Mutex::new(TunnelTable::default()),
        }
    }
}

impl Transport for MultiTransport {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        let mut sent = 0;
        for iface in &self.ifaces {
            sent += iface.broadcast(bytes.clone()).await;
        }
        sent
    }

    async fn broadcast_except(&self, except: TransportAddr, bytes: Vec<u8>) -> usize {
        // G9 (только dual-transport): `broadcast_except` = relay-путь
        // (node.rs prepare_relayed_*). При ≥2 iface тот же пакет может
        // вернуться петлёй через другой iface ⇒ dedup по хешу. N=1 ⇒
        // прозрачно (S0-инвариант). Lock КРАТКИЙ — sync, до await.
        if self.ifaces.len() >= 2 {
            let mut t = self.tunnel.lock().expect("tunnel mutex poisoned");
            if t.already_relayed(&bytes) {
                return 0; // петля — этот пакет уже релеился.
            }
        }
        // Каждый Iface сам матчит вариант `except`: на iface-источнике
        // echo-peer исключается, на прочих — полный broadcast (это и
        // есть корректный relay fan-out; анти-loop seam уже в impl'ах
        // ServerHandle/AutoInterfaceHandle/TcpClientHandle/Ble).
        let mut sent = 0;
        for iface in &self.ifaces {
            sent += iface.broadcast_except(except, bytes.clone()).await;
        }
        sent
    }

    async fn send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        // Адрес однозначно принадлежит одному Iface (по варианту
        // `TransportAddr`): не тот Iface вернёт `InvalidInput`-guard.
        // Возвращаем первый Ok, иначе последнюю ошибку (node.rs:676 —
        // log+continue, retry-семантики на ошибке нет).
        let mut last_err = None;
        for iface in &self.ifaces {
            match iface.send_to(addr, bytes.clone()).await {
                Ok(()) => return Ok(()),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "MultiTransport: нет iface для адреса",
            )
        }))
    }

    async fn recv(&mut self) -> Option<TransportEvent> {
        // dep-free select_all: poll каждого `iface.recv()` по кругу.
        // `min-transport` без `futures` (ноль новых deps, #3).
        // Cancel-safe: нижние recv = mpsc (cancel-safe) либо
        // `tokio::select!` над mpsc (`AutoInterfaceHandle::recv`,
        // transport.rs:139 — `live_peers.read()` ПОСЛЕ select-резолва,
        // вне cancel-точки); `futs` пересоздаётся каждый вызов recv,
        // node_loop пересоздаёт recv каждую итерацию select!.
        //
        // N>1 close-семантика (один iface вернул None ≠ узел закрыт) —
        // вводится в S2; при N=1 поведение тождественно прежнему
        // (single-iface close → node_loop exit) ⇒ wire-нейтрально.
        let len = self.ifaces.len();
        let start = self.next;
        self.next = (self.next + 1) % len;

        let mut futs: Vec<_> = self
            .ifaces
            .iter_mut()
            .map(|i| Box::pin(i.recv()))
            .collect();

        poll_fn(|cx| {
            for off in 0..len {
                let idx = (start + off) % len;
                if let Poll::Ready(ev) = futs[idx].as_mut().poll(cx) {
                    return Poll::Ready(ev);
                }
            }
            Poll::Pending
        })
        .await
    }
}
