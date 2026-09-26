// SPDX-License-Identifier: Apache-2.0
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
    /// НЕ адрес: ключ — усечённый SHA-256 самого relay-пакета, остаётся
    /// 16-байтовым при расширении адреса.
    seen: HashMap<[u8; 16], Instant>,
}

impl TunnelTable {
    /// `true` ⇒ этот пакет уже релеился в пределах TTL (петля —
    /// не релеить повторно). `false` ⇒ первый раз (записан, релеить).
    ///
    /// `RELAY-DEDUP-FULL-SCAN-PER-PACKET`: истечение читается **у своей
    /// записи**, а не безусловным `retain`'ом всей карты на каждом
    /// relay-пакете. Прежний порядок делал два полных прохода на пакет:
    /// `retain` (46% вызова) и `min_by_key` при вытеснении (30%) — против 20%
    /// на обязательный SHA-256; на занятой таблице доля `retain`'а росла
    /// 0.121 → 0.329 → 0.759 при занятости 16 → 64 → 256 (release, N=100 000,
    /// 7 повторов, медиана).
    ///
    /// Комментарий «дёшево при cap=256» описывал ОДИН проход и был верен про
    /// него: цена не в размере карты, а в том, что проходов столько же,
    /// сколько пакетов. Решение при этом не изменилось — запись за TTL
    /// читается здесь ровно так же, как её читало отсутствие после `retain`'а.
    fn already_relayed(&mut self, bytes: &[u8]) -> bool {
        let now = Instant::now();
        let digest = Sha256::digest(bytes);
        let mut key = [0u8; 16];
        key.copy_from_slice(&digest[..16]);

        if let Some(seen_at) = self.seen.get_mut(&key) {
            if now.duration_since(*seen_at) < TUNNEL_TTL {
                return true;
            }
            // Запись протухла — это тот же случай, что «не видели».
            *seen_at = now;
            return false;
        }
        self.make_room(now);
        self.seen.insert(key, now);
        false
    }

    /// Освободить место под новую запись: сперва снять протухшие, и лишь если
    /// это не помогло — вытеснить старейшую. Оба полных прохода живут здесь,
    /// то есть раз на [`TUNNEL_CAP`] вставок, а не раз на пакет.
    fn make_room(&mut self, now: Instant) {
        if self.seen.len() < TUNNEL_CAP {
            return;
        }
        self.seen.retain(|_, t| now.duration_since(*t) < TUNNEL_TTL);
        if self.seen.len() >= TUNNEL_CAP {
            if let Some(oldest) = self.seen.iter().min_by_key(|(_, t)| **t).map(|(k, _)| *k) {
                self.seen.remove(&oldest);
            }
        }
    }
}

#[cfg(test)]
mod tunnel_table_tests {
    use super::*;

    /// `RELAY-DEDUP-FULL-SCAN-PER-PACKET`: перенос истечения к записи не
    /// меняет решения. Дубль в окне подавляется, уникальный пакет проходит,
    /// а таблица не перерастает потолок.
    #[test]
    fn dedup_decision_survives_the_lazy_expiry() {
        let mut t = TunnelTable::default();
        assert!(!t.already_relayed(b"first"), "первый раз — релеим");
        assert!(t.already_relayed(b"first"), "копия по петле — подавляем");
        assert!(!t.already_relayed(b"second"), "другой пакет проходит");
    }

    #[test]
    fn table_stays_within_the_cap() {
        let mut t = TunnelTable::default();
        let probes = TUNNEL_CAP * 4;
        for i in 0..probes {
            assert!(
                !t.already_relayed(&i.to_be_bytes()),
                "пакет {i} уникален — обязан пройти"
            );
            assert!(t.seen.len() <= TUNNEL_CAP, "потолок пробит на {i}");
        }
        // Справка об исполнении: путь вставки пройден каждой из probes
        // итераций, то есть потолок держали не «ноль попыток».
        assert_eq!(t.seen.len(), TUNNEL_CAP);
        assert_eq!(probes, TUNNEL_CAP * 4);
    }

    /// Ключ записи, посчитанный НЕ вызовом [`TunnelTable::already_relayed`].
    ///
    /// Иначе проверить «лежит ли запись» было бы нечем: сам предикат при
    /// промахе ВСТАВЛЯЕТ запись и тем вытесняет ещё одну — прибор менял бы
    /// то, что мерит. Формула повторена руками (литерал-трипвайр): смена
    /// ключа в коде обязана покраснеть здесь, а не быть унаследованной.
    fn key_of(bytes: &[u8]) -> [u8; 16] {
        let digest = Sha256::digest(bytes);
        let mut key = [0u8; 16];
        key.copy_from_slice(&digest[..16]);
        key
    }

    /// `TUNNEL-CAP-EVICTION-UNMEASURED`: цена потолка — снята, а не оценена.
    ///
    /// **Что именно мерится.** Запись бэклога спрашивала «дают ли 257
    /// различных пакетов релейные петли». Прибор здесь отвечает на половину,
    /// которая живёт в этом модуле: **сколько записей подавления теряется и
    /// на каком по счёту пакете**. Топологического следствия он не
    /// показывает и не притворяется, что показывает.
    ///
    /// **Результат — окно в пакетах, а не в секундах.** Вытеснение
    /// один-к-одному: каждый пакет сверх потолка снимает ровно одну прежнюю
    /// запись, при живом TTL. То есть подавление петли держится не
    /// [`TUNNEL_TTL`], а `TUNNEL_CAP` релей-пакетов — что короче, то и
    /// действует.
    ///
    /// Обе руки обязательны: без первой зеленела бы таблица, теряющая записи
    /// раньше потолка; без второй — таблица, не теряющая их вовсе.
    #[test]
    fn suppression_window_is_the_cap_in_packets_not_the_ttl() {
        // Литерал-трипвайр: числа выписаны руками, а не взяты из тех же
        // констант, которыми считает код, — иначе тест пошёл бы за ними и от
        // смены значения не покраснел. Отсюда же читается темп, выше которого
        // окно упирается в потолок, а не в TTL: 256 / 30 с ≈ 8.5 релей-пакетов
        // в секунду.
        assert_eq!(TUNNEL_CAP, 256);
        assert_eq!(TUNNEL_TTL, Duration::from_secs(30));

        let mut t = TunnelTable::default();
        let victim: &[u8] = b"echo of a relayed packet";
        assert!(!t.already_relayed(victim), "первая встреча — релеим");

        // Рука 1: потолок минус одна запись — жертва ещё на месте.
        let mut inserted = 0usize;
        for i in 0..TUNNEL_CAP - 1 {
            assert!(!t.already_relayed(&(i as u64).to_be_bytes()));
            inserted += 1;
        }
        assert_eq!(inserted, TUNNEL_CAP - 1, "справка: столько вставок прошло");
        assert_eq!(t.seen.len(), TUNNEL_CAP);
        assert!(
            t.seen.contains_key(&key_of(victim)),
            "до потолка запись обязана жить: TTL {TUNNEL_TTL:?} не истёк"
        );

        // Рука 2: ещё один чужой пакет — и жертва вытеснена, хотя её TTL цел.
        assert!(!t.already_relayed(&(u64::MAX).to_be_bytes()));
        assert_eq!(t.seen.len(), TUNNEL_CAP, "потолок не сдвинулся");
        assert!(
            !t.seen.contains_key(&key_of(victim)),
            "запись пережила {TUNNEL_CAP}-й пакет — окно шире потолка"
        );

        // Следствие, ради которого мерили: тот же байт-в-байт кадр,
        // прилетевший петлёй, теперь релеится ВТОРОЙ раз.
        assert!(
            !t.already_relayed(victim),
            "подавление потеряно — это и есть цена вытеснения"
        );
        // И ровно второй, а не бесконечно: повторная вставка восстановила
        // запись, третья копия снова подавляется. Дубль ограничен.
        assert!(
            t.already_relayed(victim),
            "после переучёта — снова подавлен"
        );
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
    /// `F12-BROADCAST-DROP-UNCOUNTED`: сколько кадров отбросил каждый
    /// интерфейс, в порядке `ifaces`. Сумма без разбивки называет «сколько»,
    /// но не «кто», а лечение у перегруженного TCP-пира и у BLE разное.
    pub fn dropped_frames_per_iface(&self) -> Vec<u64> {
        self.ifaces.iter().map(|i| i.dropped_frames()).collect()
    }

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

/// Dep-free конкурентный join: поллит все футуры одновременно до готовности
/// и возвращает сумму их `usize`-выходов. В отличие от последовательного
/// await-цикла, медленный/полумёртвый iface больше НЕ сериализует fan-out за
/// собой — суммарная задержка = самый медленный один iface, а не сумма всех.
/// Ноль новых deps (тот же `poll_fn`-паттерн, что и в `recv`). Завершённые
/// футуры повторно не поллятся (`done[i]`-гейт).
///
/// Здесь снят head-of-line-blocking живых-но-медленных. Зависший iface общий
/// return больше не держит, но НЕ из-за таймаута: все четыре `broadcast`'а под
/// этим join'ом ставят кадр в очередь **неблокирующим** `try_send` и роняют
/// его при переполнении (`ServerSender::broadcast`, `TcpClientHandle::
/// broadcast`, `BleTransportHandle::broadcast`, UDP-датаграмма
/// `auto_iface`) — `F12-TX-STALL-UNBOUNDED-AWAIT`. `SEND_ENQUEUE_TIMEOUT`
/// сюда не относится: он сторожит `send_to`/`send_to_peer`, а те через
/// `join_sum` не идут. Цена — дропнутый кадр, а не зависший узел; счётчик
/// дропов см. `dropped_frames`. Per-socket dead-marker (не поллить мёртвый
/// сокет вовсе) остаётся оптимизацией, а не корректностью.
async fn join_sum<F: Future<Output = usize>>(futs: Vec<F>) -> usize {
    let mut pinned: Vec<_> = futs.into_iter().map(Box::pin).collect();
    let mut done: Vec<Option<usize>> = vec![None; pinned.len()];
    poll_fn(|cx| {
        let mut all_ready = true;
        for (i, f) in pinned.iter_mut().enumerate() {
            if done[i].is_none() {
                match f.as_mut().poll(cx) {
                    Poll::Ready(n) => done[i] = Some(n),
                    Poll::Pending => all_ready = false,
                }
            }
        }
        if all_ready {
            Poll::Ready(done.iter().map(|d| d.unwrap_or(0)).sum())
        } else {
            Poll::Pending
        }
    })
    .await
}

impl Transport for MultiTransport {
    /// `F12-BROADCAST-DROP-UNCOUNTED`: сумма по интерфейсам. Разбивку даёт
    /// [`MultiTransport::dropped_frames_per_iface`] — на мультиинтерфейсном
    /// узле сумма не отвечает на вопрос «какой линк захлёбывается».
    fn dropped_frames(&self) -> u64 {
        self.ifaces.iter().map(|i| i.dropped_frames()).sum()
    }

    /// `ANNOUNCE-CAP-BANDWIDTH`: САМАЯ УЗКАЯ из известных полос, а не сумма.
    ///
    /// Сумма была бы неверна по смыслу вопроса: announce уходит в broadcast на
    /// ВСЕ плечи, то есть одно и то же сообщение занимает эфир каждого. Узел с
    /// быстрым Wi-Fi и медленным BLE не получает от их сложения права шуметь —
    /// его ограничивает медленное плечо. Плечи, не знающие своей полосы, из
    /// расчёта выпадают: неизвестное не должно ни повышать оценку, ни занижать
    /// её до нуля.
    fn capacity_bps(&self) -> Option<u64> {
        self.ifaces.iter().filter_map(|i| i.capacity_bps()).min()
    }

    /// `RELAY-DOES-NOT-CHECK-MTU`: минимум по плечам, но **неизвестное здесь
    /// обнуляет ответ**, а не выпадает из минимума.
    ///
    /// Разница с [`Self::capacity_bps`] прямо над этим методом — не
    /// небрежность и не копипаста с поправкой. Там вопрос «сколько мы вправе
    /// шуметь», и плечо, не знающее своей полосы, не должно ни повышать
    /// оценку, ни ронять её в ноль. Здесь вопрос «влезет ли кадр», и он
    /// задаётся перед fan-out'ом, который уйдёт на ВСЕ плечи разом: одно
    /// плечо с неизвестным потолком делает неизвестным общий ответ. Выкинь
    /// его из минимума — и получишь «влезает», опираясь на плечи, которые
    /// этот кадр даже не понесут.
    fn mtu(&self) -> Option<usize> {
        self.ifaces
            .iter()
            .map(|i| i.mtu())
            .try_fold(usize::MAX, |acc, m| m.map(|m| acc.min(m)))
    }

    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        // Конкурентный fan-out (не последовательный await) — один медленный
        // iface не тормозит доставку остальным пирам (sum→max латентность).
        match self.ifaces.len() {
            0 => 0,
            1 => self.ifaces[0].broadcast(bytes).await,
            _ => {
                join_sum(
                    self.ifaces
                        .iter()
                        .map(|i| i.broadcast(bytes.clone()))
                        .collect(),
                )
                .await
            }
        }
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
        // Конкурентный fan-out (см. `broadcast`): медленный iface не
        // сериализует relay остальным.
        match self.ifaces.len() {
            0 => 0,
            1 => self.ifaces[0].broadcast_except(except, bytes).await,
            _ => {
                join_sum(
                    self.ifaces
                        .iter()
                        .map(|i| i.broadcast_except(except, bytes.clone()))
                        .collect(),
                )
                .await
            }
        }
    }

    fn owns(&self, addr: &TransportAddr) -> bool {
        self.ifaces.iter().any(|i| i.owns(addr))
    }

    async fn send_to(&self, addr: TransportAddr, mut bytes: Vec<u8>) -> io::Result<()> {
        // Раньше пакет клонировался ДЛЯ КАЖДОГО iface и «не тот» отсеивался
        // своим `InvalidInput`-guard'ом — до N−1 лишних копий полного пакета
        // на каждую адресную отправку. Теперь перебираются только владельцы.
        //
        // Перебор, а не `find`: один Tcp-адрес принадлежит и `ServerHandle`
        // (владеет любым Tcp), и `TcpClientHandle` (владеет своим пиром), так
        // что кандидатов может быть двое. Возвращаем первый Ok, иначе
        // последнюю ошибку (node.rs — log+continue, retry-семантики нет).
        let owners: Vec<&Iface> = self.ifaces.iter().filter(|i| i.owns(&addr)).collect();
        let last = owners.len();
        let mut last_err = None;
        for (idx, iface) in owners.into_iter().enumerate() {
            // Последнему кандидату буфер отдаётся движением — ноль копий в
            // самом частом случае (единственный владелец).
            let payload = if idx + 1 == last {
                std::mem::take(&mut bytes)
            } else {
                bytes.clone()
            };
            match iface.send_to(addr, payload).await {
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

        let mut futs: Vec<_> = self.ifaces.iter_mut().map(|i| Box::pin(i.recv())).collect();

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

#[cfg(test)]
mod join_tests {
    use super::join_sum;
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    /// Футура, которая один раз возвращает Pending (будит себя), затем Ready(n).
    /// Проверяет, что `join_sum` не зависает на pending-фьючере и суммирует все.
    struct PendOnce {
        polled: bool,
        val: usize,
    }
    impl Future for PendOnce {
        type Output = usize;
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<usize> {
            if self.polled {
                Poll::Ready(self.val)
            } else {
                self.polled = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    #[tokio::test]
    async fn join_sum_sums_all_and_survives_pending() {
        let futs = vec![
            PendOnce {
                polled: false,
                val: 1,
            },
            PendOnce {
                polled: true,
                val: 2,
            }, // ready immediately
            PendOnce {
                polled: false,
                val: 3,
            },
        ];
        assert_eq!(join_sum(futs).await, 6);
    }

    #[tokio::test]
    async fn join_sum_empty_is_zero() {
        let futs: Vec<PendOnce> = vec![];
        assert_eq!(join_sum(futs).await, 0);
    }
}
