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

use std::future::{poll_fn, Future};
use std::io;
use std::task::Poll;

use crate::iface::Iface;
use crate::transport::{Transport, TransportAddr, TransportEvent};

/// G9 tunnel-table: anti-loop при BLE↔Wi-Fi релее. **S0 = скаффолд**
/// (тип без поведения). Активация — S2: на `recv` ключуем
/// `packet_hash`; повтор → drop; иначе relay на ДРУГИЕ iface (LRU
/// cap 256, TTL ~30s). При N=1 (single-iface prod) Reticulum
/// hop-limit / `broadcast_except` / `our_transport_id` уже
/// анти-loop'ят; packet-hash dedup здесь рисковал бы легит-
/// ретрансмитами и нечем тестировать его цель (нет cross-iface
/// relay) → поведение вводится с `MockBleTransport` в S2.
#[derive(Default)]
pub struct TunnelTable {
    // S2: LruMap<[u8; 16] packet_hash, (TransportAddr arrival, Instant)>.
    // Пусто by-design — см. doc-comment.
}

/// Узел держит несколько интерфейсов одновременно (Шаг 6: BLE +
/// AutoInterface). Send-методы fan-out'ят по всем; `recv` сливает
/// события всех `Iface` в один поток (dep-free select_all).
pub struct MultiTransport {
    ifaces: Vec<Iface>,
    /// Round-robin старт для `recv`-poll — иначе `ifaces[0]` голодал
    /// бы остальных под нагрузкой (advisor).
    next: usize,
    _tunnel: TunnelTable,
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
            _tunnel: TunnelTable::default(),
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
        // Каждый Iface сам матчит вариант `except`: на iface-источнике
        // echo-peer исключается, на прочих — полный broadcast (это и
        // есть корректный relay fan-out; анти-loop seam уже в impl'ах
        // ServerHandle/AutoInterfaceHandle/TcpClientHandle).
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
