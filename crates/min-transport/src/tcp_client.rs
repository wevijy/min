// SPDX-License-Identifier: Apache-2.0
//! Persistent TCP-клиент с HDLC framing'ом для обмена Reticulum announce-пакетами.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use min_packet::{
    drain_hdlc_frames, hdlc_decode_frame, hdlc_encode, AnnouncePacket, AnnounceParseError,
    DataPacket, HdlcError, LinkProof, LinkRequest, PacketDestinationType, PacketFlags, PacketType,
    PathRequest,
};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{debug, trace, warn};

use crate::ifac::{apply_inbound, apply_outbound, IfacContext};
use crate::obfs::{client_handshake, spawn_pump, spawn_pump_io, ClientObfs};
use crate::tcp_server::{PEER_IDLE_TIMEOUT, PEER_WRITE_TIMEOUT};
use crate::transport::SEND_ENQUEUE_TIMEOUT;

/// Размер буфера приёма за один read. 8192 — компромисс между латентностью и аллокациями.
const READ_CHUNK: usize = 8192;
/// Максимальный размер незавершённого frame в буфере. Защита от malicious peer,
/// который шлёт мегабайты без FLAG. 64 KiB достаточно для любого валидного Reticulum-пакета.
const MAX_PENDING_FRAME: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("TCP I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("HDLC framing error: {0}")]
    Hdlc(#[from] HdlcError),
    #[error("announce parse error: {0}")]
    Parse(#[from] AnnounceParseError),
    #[error("peer закрыл соединение")]
    PeerClosed,
    #[error("буфер frame превысил {limit} байт, peer возможно malicious")]
    FrameTooLarge { limit: usize },
    /// `TCP-SERVER-NO-CONN-CAP-NO-IDLE-TIMEOUT`: соединение молчало в обе
    /// стороны дольше потолка простоя и закрыто нами.
    #[error("соединение простаивало дольше {}s и закрыто", .after.as_secs())]
    IdleTimeout { after: std::time::Duration },
    /// `TCP-PEER-WRITE-NO-TIMEOUT` (TASK-214): the peer took no bytes of an
    /// outbound frame within the write timeout and is closed by us.
    #[error("peer did not read for {}s, connection closed", .after.as_secs())]
    WriteTimeout { after: std::time::Duration },
}

/// A byte stream a handler runs on: a plain socket, or the handler's end of
/// a wrapper pump ([`crate::obfs::spawn_pump`]).
pub(crate) trait Conn: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Conn for T {}

/// Open a connection to `addr`, wrapped when `obfs` is given. With a wrapper
/// the handshake is part of the connect: a node that does not answer as the
/// node of the link is a failed connect, never a plain fallback.
pub(crate) async fn open_conn(
    addr: impl tokio::net::ToSocketAddrs,
    obfs: Option<&ClientObfs>,
) -> Result<Box<dyn Conn>, ClientError> {
    let mut stream = TcpStream::connect(addr).await?;
    stream.set_nodelay(true)?;
    let Some(obfs) = obfs else {
        return Ok(Box::new(stream));
    };
    if let Some(target) = obfs.tls() {
        let peer = stream.peer_addr().ok();
        let mut plain = crate::tls_client::tls_connect(stream, target).await?;
        let session = client_handshake(&mut plain, obfs).await?;
        return Ok(Box::new(spawn_pump_io(plain, session, obfs.params(), peer)));
    }
    let session = client_handshake(&mut stream, obfs).await?;
    Ok(Box::new(spawn_pump(stream, session, obfs.params())))
}

/// Persistent клиент: устанавливает TCP, держит соединение, шлёт исходящие announce,
/// принимает входящие до явного `close()` или закрытия peer'ом.
pub struct TcpAnnounceClient {
    stream: Box<dyn Conn>,
    rx_buf: Vec<u8>,
    /// Пакеты, распарсенные из одного read-батча, но ещё не отданные
    /// caller'у. Раньше `try_extract_packet` возвращал первый пакет батча,
    /// а остальные кадры выбрасывал (уже сдренированы из `rx_buf`) —
    /// silent packet loss, когда, например, LinkProof приходит в одном
    /// чтении с announce.
    pending: VecDeque<IncomingPacket>,
    ifac: Option<IfacContext>,
}

impl TcpAnnounceClient {
    /// Подключиться к `addr` (например `127.0.0.1:4242`).
    pub async fn connect(addr: &str, ifac: Option<IfacContext>) -> Result<Self, ClientError> {
        Self::connect_obfs(addr, ifac, None).await
    }

    /// [`Self::connect`], wrapped by the link's `w` profile when `obfs` is
    /// given.
    pub async fn connect_obfs(
        addr: &str,
        ifac: Option<IfacContext>,
        obfs: Option<&ClientObfs>,
    ) -> Result<Self, ClientError> {
        let stream = open_conn(addr, obfs).await?;
        debug!(
            addr,
            ifac = ifac.is_some(),
            wrapped = obfs.is_some(),
            "TCP connected"
        );
        Ok(Self {
            stream,
            rx_buf: Vec::with_capacity(READ_CHUNK),
            pending: VecDeque::new(),
            ifac,
        })
    }

    /// Отправить announce-пакет. Сериализуется, оборачивается HDLC, пишется в сокет.
    pub async fn send_announce(&mut self, packet: &AnnouncePacket) -> Result<(), ClientError> {
        self.send_raw(&packet.to_bytes()).await
    }

    /// Отправить data-пакет (зашифрованный envelope внутри).
    pub async fn send_data(&mut self, packet: &DataPacket) -> Result<(), ClientError> {
        self.send_raw(&packet.to_bytes()).await
    }

    /// Отправить LINK_REQUEST (initiator side).
    pub async fn send_link_request(&mut self, packet: &LinkRequest) -> Result<(), ClientError> {
        self.send_raw(&packet.to_bytes()).await
    }

    /// Отправить PATH_REQUEST (PLAIN-data к фиксированному `rnstransport.path.request` адресу).
    pub async fn send_path_request(&mut self, packet: &PathRequest) -> Result<(), ClientError> {
        self.send_raw(&packet.to_bytes()).await
    }

    async fn send_raw(&mut self, raw: &[u8]) -> Result<(), ClientError> {
        let framed = hdlc_encode(&apply_outbound(self.ifac.as_ref(), raw));
        trace!(
            packet_bytes = raw.len(),
            framed_bytes = framed.len(),
            "sending packet"
        );
        self.stream.write_all(&framed).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Прочитать один входящий announce. Не-announce frame'ы пропускаются.
    pub async fn recv_announce(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<AnnouncePacket>, ClientError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            while let Some(pkt) = self.try_extract_packet()? {
                if let IncomingPacket::Announce(a) = pkt {
                    return Ok(Some(a));
                }
                // Data — пропускаем для этого метода.
            }

            if self.rx_buf.len() > MAX_PENDING_FRAME {
                return Err(ClientError::FrameTooLarge {
                    limit: MAX_PENDING_FRAME,
                });
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let remaining = deadline - now;

            let mut chunk = vec![0u8; READ_CHUNK];
            let read_fut = self.stream.read(&mut chunk);
            let res = tokio::time::timeout(remaining, read_fut).await;
            match res {
                Err(_) => return Ok(None),
                Ok(Ok(0)) => return Err(ClientError::PeerClosed),
                Ok(Ok(n)) => {
                    self.rx_buf.extend_from_slice(&chunk[..n]);
                    trace!(read = n, buf = self.rx_buf.len(), "recv chunk");
                }
                Ok(Err(e)) => return Err(ClientError::Io(e)),
            }
        }
    }

    /// Прочитать **любой** входящий пакет (Announce или Data).
    pub async fn recv_packet(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<IncomingPacket>, ClientError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(pkt) = self.try_extract_packet()? {
                return Ok(Some(pkt));
            }

            if self.rx_buf.len() > MAX_PENDING_FRAME {
                return Err(ClientError::FrameTooLarge {
                    limit: MAX_PENDING_FRAME,
                });
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let remaining = deadline - now;

            let mut chunk = vec![0u8; READ_CHUNK];
            let read_fut = self.stream.read(&mut chunk);
            match tokio::time::timeout(remaining, read_fut).await {
                Err(_) => return Ok(None),
                Ok(Ok(0)) => return Err(ClientError::PeerClosed),
                Ok(Ok(n)) => self.rx_buf.extend_from_slice(&chunk[..n]),
                Ok(Err(e)) => return Err(ClientError::Io(e)),
            }
        }
    }

    /// Корректно закрыть соединение (half-close write side).
    pub async fn close(&mut self) -> Result<(), ClientError> {
        self.stream.shutdown().await?;
        Ok(())
    }

    /// Попытаться выделить и распарсить один пакет (Announce или Data) из буфера.
    /// Все полные кадры батча парсятся сразу и складываются в `pending` —
    /// caller получает их по одному без потерь.
    fn try_extract_packet(&mut self) -> Result<Option<IncomingPacket>, ClientError> {
        if let Some(p) = self.pending.pop_front() {
            return Ok(Some(p));
        }
        self.pending
            .extend(parse_frames(&mut self.rx_buf, None, self.ifac.as_ref()));
        Ok(self.pending.pop_front())
    }
}

/// S6-A4c marker-байт pre-Link фрагмента PQ-handshake'а. Префиксует КАЖДЫЙ
/// generic-фрагмент ([`crate::preauth_frag`]) на wire. Marker снимается на
/// парсе; `IncomingPacket::PreauthFragment` несёт сырой фрагмент
/// (`[hs_id|seq|total|payload]`).
///
/// ⚠️ **Значение сменено с `0xFF` на `0x0A` (`IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7`).**
/// Прежнее опиралось на верхние биты `11`, невозможные у `flags`, — и ровно
/// этим ломалось об IFAC: обёртка форсит бит 7 (`ifac.rs:154`), а снимает его
/// безусловно (`:213`), так что подписанный `0xFF` возвращался как `0x7F` и
/// кадр гибнул на несовпадении токена. Замер: с одним сегментом доходило
/// 0 фрагментов из 3, без сегмента — 3 из 3.
///
/// `0x0A` = `(packet_type = LinkRequest, destination_type = Plain)`, бит 7
/// снят. Пара законная по `PacketFlags`, но **не собирается ни одним нашим
/// строителем** (`LinkRequest` строится только с `Single` —
/// `min-packet/src/link.rs:187,454`; `Plain` — только с `Data`) и не
/// обслуживается ни одним армом `try_parse_packet` ⇒ сегодня падала бы в
/// дефолтный арм.
///
/// Свободного значения без бита 7 не существует в принципе: `PacketFlags::pack`
/// биективно накрывает все 128 байт `0x00..0x7F` (рука
/// `all_128_legal_flags_bytes_are_free_of_the_wrapped_bit`). Поэтому маркер
/// перестал быть структурно невозможным и различитель стал **двойным**: маркер
/// И [`crate::preauth_frag::header_high_bytes_are_free`].
pub const PREAUTH_FRAG_MARKER: u8 = 0x0A;

// Variant sizes are inherently large and skewed by post-quantum wire material
// (ML-KEM ct / ML-DSA sig in Announce and LinkProof). This is a parse-dispatch
// enum consumed immediately after construction, so boxing every large variant
// would only add allocation churn on the hot recv path for marginal stack savings.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum IncomingPacket {
    Announce(AnnouncePacket),
    Data(DataPacket),
    LinkRequest(LinkRequest),
    LinkProof(LinkProof),
    PathRequest(PathRequest),
    Proof(min_packet::ProofPacket),
    /// S6-A4c: фрагмент pre-Link PQ-handshake'а (`[hs_id|seq|total|payload]`,
    /// marker-байт уже снят). Реассемблится node-loop'ом через
    /// [`crate::preauth_guard::PreauthGuard`] до парса LR/LP.
    PreauthFragment(Vec<u8>),
}

/// Почему кадр не стал пакетом. `PARSE-FAILURE-WARNS-PER-PACKET`.
///
/// Причины разделены, а не слиты в одну: «announce от соседа другой версии»
/// и «битый HDLC на линии» лечатся по-разному, и одноразовое предупреждение
/// по одной причине не должно гасить первое предупреждение по другой.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseFailure {
    Announce,
    PathRequest,
    Data,
    LinkRequest,
    LinkProof,
    Proof,
    /// Кадр не прошёл HDLC-раскадрирование.
    Hdlc,
}

/// Все причины поимённо. Существует ради счётчика рассмотренного: рука,
/// перебирающая причины, обязана видеть их все, а не те, что вспомнил автор.
pub const PARSE_FAILURE_KINDS: [ParseFailure; 7] = [
    ParseFailure::Announce,
    ParseFailure::PathRequest,
    ParseFailure::Data,
    ParseFailure::LinkRequest,
    ParseFailure::LinkProof,
    ParseFailure::Proof,
    ParseFailure::Hdlc,
];

/// Сколько кадров погашено по каждой причине и сколько раз об этом сказано.
///
/// Счётчики процессные, а не на интерфейс, по той же причине, что и у
/// [`crate::ifac::note_foreign_segment_frame`]: [`try_parse_packet`] —
/// свободная функция, состояния интерфейса в ней нет.
static PARSE_FAILURES: [AtomicU64; PARSE_FAILURE_KINDS.len()] =
    [const { AtomicU64::new(0) }; PARSE_FAILURE_KINDS.len()];
static PARSE_FAILURES_SPOKEN: [AtomicU64; PARSE_FAILURE_KINDS.len()] =
    [const { AtomicU64::new(0) }; PARSE_FAILURE_KINDS.len()];

/// Учесть погашенный кадр и решить, говорить ли вслух.
///
/// `PARSE-FAILURE-WARNS-PER-PACKET`: раньше каждый неразобравшийся кадр давал
/// безусловный `warn!`, и дефолтный фильтр CLI (`EnvFilter::new("info")`) его
/// пропускал. Замер на боевом `target/debug/min`: 2000 негодных кадров → лог
/// +2003 строки, 427 696 байт при ~8 Б на кадр на проводе, то есть **усиление
/// записи на диск ≈26×** от неаутентифицированного пира. Вторым эффектом
/// одноразовые диагностики тонули в шуме.
///
/// `true` — сказать (первый случай этой причины за процесс), `false` — молчать.
/// Решение живёт здесь и больше нигде — по тому же правилу, что у
/// `auto_iface::data::DataDropCounts::diagnose`: «сказал на первом» и
/// «промолчал на втором» различаются только тем, что решение можно позвать
/// напрямую и посчитать `true`.
pub fn note_parse_failure(kind: ParseFailure) -> bool {
    let i = kind as usize;
    if PARSE_FAILURES[i].fetch_add(1, Ordering::Relaxed) != 0 {
        return false;
    }
    PARSE_FAILURES_SPOKEN[i].fetch_add(1, Ordering::Relaxed);
    true
}

/// Сколько кадров погашено по этой причине за жизнь процесса.
pub fn parse_failures(kind: ParseFailure) -> u64 {
    PARSE_FAILURES[kind as usize].load(Ordering::Relaxed)
}

/// Сколько раз об этой причине сказано вслух. Пара к [`parse_failures`]:
/// расхождение и есть «предупредили один раз, а случилось N».
pub fn parse_failures_spoken(kind: ParseFailure) -> u64 {
    PARSE_FAILURES_SPOKEN[kind as usize].load(Ordering::Relaxed)
}

/// Один сайт гашения: посчитать, сказать один раз, дальше в `trace`.
fn note_and_log(kind: ParseFailure, err: &dyn std::fmt::Display) {
    if note_parse_failure(kind) {
        warn!(
            ?kind,
            error = %err,
            "transport: кадр не разобрался. Дальше по этой причине молча — \
             безусловный warn на каждый кадр давал ≈26-кратное усиление записи \
             на диск от неаутентифицированного пира"
        );
    } else {
        trace!(?kind, error = %err, "transport: кадр не разобрался");
    }
}

/// Попытаться распарсить wire-байты как один из известных пакет-типов.
///
/// Dispatch'ит по байту `flags` (packet_type + destination_type), а затем
/// делегирует конкретному парсеру. Это быстрее и устойчивее, чем
/// каскад "пробуем парсер за парсером" (избегаем TooShort / mismatch'ей).
///
/// Здесь же стоит гейт чужого IFAC-сегмента
/// ([`crate::ifac::has_ifac_wrapped_bit`]): это единственное место в
/// библиотеке, где конструируется [`IncomingPacket`], поэтому один гейт
/// закрывает все приёмные пути сразу.
pub fn try_parse_packet(raw: &[u8]) -> Option<IncomingPacket> {
    if raw.is_empty() {
        return None;
    }
    // `IFAC-NO-SEGMENT-RELAYS-FOREIGN-FRAMES`: кадр чужого IFAC-сегмента,
    // дошедший до разбора необёрнутым. `wrap_outbound` форсит
    // `IFAC_WRAPPED_BIT` безусловно, а законный `flags` его не несёт никогда,
    // поэтому бит и есть признак. Гейт стоит ЗДЕСЬ, а не на двух приёмных
    // конвейерах, потому что `IncomingPacket` конструируется в этой функции и
    // больше нигде в библиотеке — значит закрыты TCP, UDP-плоскость
    // AutoInterface и BLE разом, а не по одному.
    //
    // ⚠️ Порядок веток сменён вместе с `PREAUTH_FRAG_MARKER`: раньше ветка
    // маркера обязана была стоять ВЫШЕ, потому что у `0xFF` бит 7 стоял
    // законно. Теперь у маркера бита нет, и гейт идёт первым — а значит
    // «кадр с битом» больше не имеет ни одного законного исключения. Это не
    // косметика: прежний порядок был единственным местом, где бит 7 означал
    // две разные вещи.
    //
    // Узла С сегментом это не касается: `unwrap_inbound` снимает бит
    // (`unmasked[0] & 0x7F`), поэтому его собственный трафик сюда с битом не
    // приходит, а чужой отбрасывается раньше, по несовпадению токена.
    if crate::ifac::has_ifac_wrapped_bit(raw) {
        if let Some(diag) = crate::ifac::note_foreign_segment_frame() {
            warn!(first_byte = raw[0], len = raw.len(), "{diag}");
        }
        trace!(
            first_byte = raw[0],
            len = raw.len(),
            "кадр чужого IFAC-сегмента погашен"
        );
        return None;
    }
    // S6-A4c: pre-Link PQ-handshake фрагмент. Различитель ДВОЙНОЙ — маркер и
    // структурная проверка заголовка, — потому что маркер после смены значения
    // сам по себе больше не невозможен для `flags` (см. PREAUTH_FRAG_MARKER).
    // Вторая половина ничего законного не отбрасывает: старшие байты
    // `seq`/`total` у принимаемого фрагмента нулевые по клампам приёмника.
    if raw[0] == PREAUTH_FRAG_MARKER && crate::preauth_frag::header_high_bytes_are_free(&raw[1..]) {
        return Some(IncomingPacket::PreauthFragment(raw[1..].to_vec()));
    }
    let flags = PacketFlags::unpack(raw[0]);
    match (flags.packet_type, flags.destination_type) {
        (PacketType::Announce, PacketDestinationType::Single) => {
            match AnnouncePacket::from_bytes(raw) {
                Ok(a) => Some(IncomingPacket::Announce(a)),
                Err(e) => {
                    note_and_log(ParseFailure::Announce, &e);
                    None
                }
            }
        }
        (PacketType::Data, PacketDestinationType::Plain) => match PathRequest::from_bytes(raw) {
            Ok(p) => Some(IncomingPacket::PathRequest(p)),
            Err(e) => {
                note_and_log(ParseFailure::PathRequest, &e);
                None
            }
        },
        (PacketType::Data, _) => match DataPacket::from_bytes(raw) {
            Ok(d) => Some(IncomingPacket::Data(d)),
            Err(e) => {
                note_and_log(ParseFailure::Data, &e);
                None
            }
        },
        (PacketType::LinkRequest, PacketDestinationType::Single) => {
            match LinkRequest::from_bytes(raw) {
                Ok(lr) => Some(IncomingPacket::LinkRequest(lr)),
                Err(e) => {
                    note_and_log(ParseFailure::LinkRequest, &e);
                    None
                }
            }
        }
        (PacketType::Proof, PacketDestinationType::Link) => match LinkProof::from_bytes(raw) {
            Ok(lp) => Some(IncomingPacket::LinkProof(lp)),
            Err(e) => {
                note_and_log(ParseFailure::LinkProof, &e);
                None
            }
        },
        (PacketType::Proof, PacketDestinationType::Single) => {
            match min_packet::ProofPacket::from_bytes(raw) {
                Ok(p) => Some(IncomingPacket::Proof(p)),
                Err(e) => {
                    note_and_log(ParseFailure::Proof, &e);
                    None
                }
            }
        }
        (pt, dt) => {
            trace!(?pt, ?dt, "пакет неизвестного типа, пропускаем");
            None
        }
    }
}

/// Удобный one-shot: подключиться, отправить один announce, корректно закрыть.
pub async fn send_announce(addr: &str, packet: &AnnouncePacket) -> Result<(), ClientError> {
    let mut client = TcpAnnounceClient::connect(addr, None).await?;
    client.send_announce(packet).await?;
    client.close().await?;
    Ok(())
}

// ----- Persistent handle для node_loop (Шаг 4 Phase 2c) -----

/// Buffer outbound bytes между caller и writer task.
///
/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: было 64 — см. разбор у
/// `tcp_server::OUTBOUND_PEER_CAPACITY`, откуда взято и число. Здесь очередь
/// одна на всё соединение, поэтому она же и есть весь исходящий бюджет узла-клиента.
const OUTBOUND_CAPACITY: usize = 512;
/// Buffer events между reader task и caller.
const CLIENT_EVENTS_CAPACITY: usize = 64;

/// Событие persistent TCP-клиента (для интеграции с `node_loop`).
#[derive(Debug)]
pub enum ClientEvent {
    /// Соединение установлено (эмитится до spawn'а handler'а).
    Connected { peer_addr: SocketAddr },
    /// Распарсенный входящий пакет.
    Packet {
        from: SocketAddr,
        packet: Box<IncomingPacket>,
    },
    /// Соединение закрыто (peer dropped или мы закрылись).
    Disconnected { peer_addr: SocketAddr },
}

/// Cheap-clone sender persistent клиента. Один peer — `broadcast` ≡ `send_to_peer`.
#[derive(Clone)]
pub struct TcpClientSender {
    peer_addr: SocketAddr,
    outbound: mpsc::Sender<Vec<u8>>,
    /// `F12-BROADCAST-DROP-UNCOUNTED`: сколько кадров отброшено переполненной
    /// очередью. См. `ServerSender::dropped`.
    dropped: Arc<AtomicU64>,
}

impl TcpClientSender {
    /// Адрес единственного peer'а.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Отправить raw-bytes (HDLC-обрамление делает writer task).
    ///
    /// Адресный путь. Ждёт места в очереди **не дольше**
    /// [`SEND_ENQUEUE_TIMEOUT`]: writer task стоит в `write_all` ровно
    /// столько, сколько пир не читает, а `node_loop` зовёт это прямо из
    /// арма `select!` — неограниченное ожидание здесь вешает узел целиком
    /// (`F12-TX-STALL-UNBOUNDED-AWAIT`).
    pub async fn send(&self, bytes: Vec<u8>) -> Result<(), TcpClientSendError> {
        match tokio::time::timeout(SEND_ENQUEUE_TIMEOUT, self.outbound.send(bytes)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(TcpClientSendError::PeerGone),
            Err(_) => Err(TcpClientSendError::EnqueueTimeout),
        }
    }

    /// Best-effort постановка в очередь без ожидания writer'а — семантика
    /// broadcast'а (зеркало `ServerSender::broadcast`, `tcp_server.rs`).
    /// `false` = очередь полна (пир не читает) либо handler ушёл: кадр
    /// дропается, вызывающий не блокируется.
    pub fn try_send(&self, bytes: Vec<u8>) -> bool {
        if self.outbound.try_send(bytes).is_ok() {
            return true;
        }
        self.dropped.fetch_add(1, Ordering::Relaxed);
        tracing::debug!(
            peer = %self.peer_addr,
            "outbound: очередь пира полна — кадр отброшен"
        );
        false
    }

    /// Сколько кадров отброшено на переполненной очереди за всё время жизни
    /// подключения. Монотонно растёт.
    pub fn dropped_frames(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Error)]
pub enum TcpClientSendError {
    #[error("peer gone (handler task ended)")]
    PeerGone,
    #[error("outbound queue full for {}s (peer not reading)", SEND_ENQUEUE_TIMEOUT.as_secs())]
    EnqueueTimeout,
}

/// Persistent TCP-клиент с фоновым handler'ом. Аналог [`ServerHandle`] для
/// исходящего соединения: один peer, `events` приходят с reader task,
/// `sender()` уходят в writer task через select!-loop.
///
/// [`ServerHandle`]: crate::tcp_server::ServerHandle
pub struct TcpClientHandle {
    peer_addr: SocketAddr,
    /// События от handler task'а. **Single-consumer** (mpsc receiver).
    pub events: mpsc::Receiver<ClientEvent>,
    sender: TcpClientSender,
}

impl TcpClientHandle {
    /// Адрес peer'а, к которому подключены.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Получить cheap-clone sender'а для outbound.
    pub fn sender(&self) -> TcpClientSender {
        self.sender.clone()
    }
}

/// Подключиться persistent'но: установить TCP, spawn'нуть handler-task и
/// вернуть [`TcpClientHandle`]. Эмитит `ClientEvent::Connected` сразу же.
pub async fn connect_persistent(
    addr: &str,
    ifac: Option<IfacContext>,
) -> Result<TcpClientHandle, ClientError> {
    let stream = TcpStream::connect(addr).await?;
    stream.set_nodelay(true)?;
    let peer_addr = stream.peer_addr()?;
    debug!(%peer_addr, ifac = ifac.is_some(), "TCP client connected (persistent)");

    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(OUTBOUND_CAPACITY);
    let (events_tx, events_rx) = mpsc::channel::<ClientEvent>(CLIENT_EVENTS_CAPACITY);

    // Capacity > 0 — отправка не заблокирует, очередь сразу с Connected.
    events_tx
        .send(ClientEvent::Connected { peer_addr })
        .await
        .map_err(|_| ClientError::PeerClosed)?;

    let events_tx_for_handler = events_tx.clone();
    tokio::spawn(async move {
        let exit = handle_client(
            stream,
            peer_addr,
            events_tx_for_handler.clone(),
            &mut out_rx,
            ifac,
        )
        .await;
        match exit {
            Err(e) => debug!(%peer_addr, error = %e, "client connection ended"),
            Ok(()) => debug!(%peer_addr, "client connection ended"),
        }
        let _ = events_tx_for_handler
            .send(ClientEvent::Disconnected { peer_addr })
            .await;
    });

    Ok(TcpClientHandle {
        peer_addr,
        events: events_rx,
        sender: TcpClientSender {
            peer_addr,
            outbound: out_tx,
            dropped: Arc::new(AtomicU64::new(0)),
        },
    })
}

/// First pause before a supervised client retries its server.
const RECONNECT_BACKOFF_MIN: Duration = Duration::from_millis(500);
/// Ceiling of the doubling pause between reconnect attempts.
const RECONNECT_BACKOFF_MAX: Duration = Duration::from_secs(30);

/// Connect to `addr` and keep reconnecting for as long as the handle lives.
///
/// Unlike [`connect_persistent`] this does not fail when the server is down:
/// only the address is resolved up front, the connection itself is made by a
/// background task that retries with a doubling pause and reports every
/// `Connected` / `Disconnected`. Frames queued while there is no connection
/// are dropped and counted in [`TcpClientSender::dropped_frames`], so a
/// reconnect never replays stale traffic (one dead server out of
/// several must not stop the node).
pub async fn connect_supervised(
    addr: &str,
    ifac: Option<IfacContext>,
) -> Result<TcpClientHandle, ClientError> {
    connect_supervised_obfs(addr, ifac, None).await
}

/// [`connect_supervised`], wrapped by the link's `w` profile when `obfs` is
/// given. `Connected` is reported only after the handshake; a failed
/// handshake is a failed connect and waits out the same backoff.
pub async fn connect_supervised_obfs(
    addr: &str,
    ifac: Option<IfacContext>,
    obfs: Option<ClientObfs>,
) -> Result<TcpClientHandle, ClientError> {
    let peer_addr = tokio::net::lookup_host(addr).await?.next().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("{addr}: no address resolved"),
        )
    })?;
    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(OUTBOUND_CAPACITY);
    let (events_tx, events_rx) = mpsc::channel::<ClientEvent>(CLIENT_EVENTS_CAPACITY);
    let dropped = Arc::new(AtomicU64::new(0));
    tokio::spawn(supervise_client(
        peer_addr,
        events_tx,
        out_rx,
        ifac,
        obfs,
        dropped.clone(),
    ));
    Ok(TcpClientHandle {
        peer_addr,
        events: events_rx,
        sender: TcpClientSender {
            peer_addr,
            outbound: out_tx,
            dropped,
        },
    })
}

/// Reconnect loop behind [`connect_supervised`]; ends when the handle is gone.
async fn supervise_client(
    peer_addr: SocketAddr,
    events_tx: mpsc::Sender<ClientEvent>,
    mut out_rx: mpsc::Receiver<Vec<u8>>,
    ifac: Option<IfacContext>,
    obfs: Option<ClientObfs>,
    dropped: Arc<AtomicU64>,
) {
    let mut backoff = RECONNECT_BACKOFF_MIN;
    loop {
        match open_conn(peer_addr, obfs.as_ref()).await {
            Ok(stream) => {
                backoff = RECONNECT_BACKOFF_MIN;
                while out_rx.try_recv().is_ok() {
                    dropped.fetch_add(1, Ordering::Relaxed);
                }
                if events_tx
                    .send(ClientEvent::Connected { peer_addr })
                    .await
                    .is_err()
                {
                    return;
                }
                let exit = handle_client(
                    stream,
                    peer_addr,
                    events_tx.clone(),
                    &mut out_rx,
                    ifac.clone(),
                )
                .await;
                let Err(e) = exit else { return };
                debug!(%peer_addr, error = %e, "supervised client connection ended");
                if events_tx
                    .send(ClientEvent::Disconnected { peer_addr })
                    .await
                    .is_err()
                {
                    return;
                }
            }
            Err(e) => debug!(%peer_addr, error = %e, "supervised client connect failed"),
        }
        let pause = tokio::time::sleep(backoff);
        tokio::pin!(pause);
        loop {
            tokio::select! {
                _ = &mut pause => break,
                frame = out_rx.recv() => match frame {
                    Some(_) => { dropped.fetch_add(1, Ordering::Relaxed); }
                    None => return,
                },
            }
        }
        backoff = (backoff * 2).min(RECONNECT_BACKOFF_MAX);
    }
}

/// Один длинный handler-task для persistent client'а. По аналогии с
/// `tcp_server::handle_peer`: select! между чтением из stream и outbound mpsc.
async fn handle_client<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    peer_addr: SocketAddr,
    events_tx: mpsc::Sender<ClientEvent>,
    out_rx: &mut mpsc::Receiver<Vec<u8>>,
    ifac: Option<IfacContext>,
) -> Result<(), ClientError> {
    let mut rx_buf: Vec<u8> = Vec::with_capacity(READ_CHUNK);
    let mut read_chunk = vec![0u8; READ_CHUNK];
    // AUDIT-4: the server's limits, kept on this side too. Without them a
    // server gone without a FIN (or one that stopped reading) parked this
    // task for good, and the supervisor never got to reconnect.
    let mut idle_deadline = tokio::time::Instant::now() + PEER_IDLE_TIMEOUT;

    loop {
        tokio::select! {
            read_res = stream.read(&mut read_chunk) => {
                idle_deadline = tokio::time::Instant::now() + PEER_IDLE_TIMEOUT;
                match read_res {
                    Ok(0) => return Err(ClientError::PeerClosed),
                    Ok(n) => {
                        rx_buf.extend_from_slice(&read_chunk[..n]);
                        if rx_buf.len() > MAX_PENDING_FRAME {
                            return Err(ClientError::FrameTooLarge {
                                limit: MAX_PENDING_FRAME,
                            });
                        }
                        drain_client_frames(&mut rx_buf, peer_addr, &events_tx, ifac.as_ref())
                            .await?;
                    }
                    Err(e) => return Err(ClientError::Io(e)),
                }
            }
            out_res = out_rx.recv() => {
                idle_deadline = tokio::time::Instant::now() + PEER_IDLE_TIMEOUT;
                match out_res {
                    Some(raw) => {
                        let framed = hdlc_encode(&apply_outbound(ifac.as_ref(), &raw));
                        let write = async {
                            stream.write_all(&framed).await?;
                            stream.flush().await
                        };
                        match tokio::time::timeout(PEER_WRITE_TIMEOUT, write).await {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) => return Err(ClientError::Io(e)),
                            Err(_) => {
                                debug!(%peer_addr, timeout = ?PEER_WRITE_TIMEOUT, "client write timeout");
                                return Err(ClientError::WriteTimeout { after: PEER_WRITE_TIMEOUT });
                            }
                        }
                        trace!(%peer_addr, bytes = framed.len(), "client sent outbound");
                    }
                    None => return Ok(()), // sender side dropped (handle ушёл)
                }
            }
            _ = tokio::time::sleep_until(idle_deadline) => {
                debug!(%peer_addr, timeout = ?PEER_IDLE_TIMEOUT, "client idle timeout");
                return Err(ClientError::IdleTimeout { after: PEER_IDLE_TIMEOUT });
            }
        }
    }
}

/// Разобрать все законченные HDLC-кадры из `rx_buf` в пакеты.
///
/// Конвейер `drain_hdlc_frames → hdlc_decode_frame → apply_inbound →
/// try_parse_packet` был выписан ТРИЖДЫ (здесь, в `drain_client_frames` и в
/// `tcp_server::drain_frames`) и отличался только тем, куда кладётся
/// результат. Хелперы существовали и раньше — дублировалась склейка.
///
/// Синхронная и чистая: диспетчеризация остаётся у вызывающих.
/// `peer` — только для логов; у announce-клиента адреса нет, и раньше его
/// строки шли без контекста вовсе.
pub(crate) fn parse_frames(
    rx_buf: &mut Vec<u8>,
    peer: Option<SocketAddr>,
    ifac: Option<&IfacContext>,
) -> Vec<IncomingPacket> {
    let frames = drain_hdlc_frames(rx_buf);
    let mut out = Vec::with_capacity(frames.len());
    for frame in frames {
        let decoded = match hdlc_decode_frame(&frame) {
            Ok(b) => b,
            Err(e) => {
                note_and_log(ParseFailure::Hdlc, &e);
                trace!(?peer, "битый HDLC frame, пропускаем");
                continue;
            }
        };
        // IFAC: снять обёртку (None ⇒ чужой сегмент/forged/non-IFAC → drop).
        let Some(raw) = apply_inbound(ifac, decoded) else {
            trace!(?peer, "IFAC reject (не наш сегмент), пропускаем");
            continue;
        };
        match try_parse_packet(&raw) {
            Some(p) => out.push(p),
            None => trace!(?peer, "неизвестный тип пакета, пропускаем"),
        }
    }
    out
}

async fn drain_client_frames(
    rx_buf: &mut Vec<u8>,
    peer_addr: SocketAddr,
    events_tx: &mpsc::Sender<ClientEvent>,
    ifac: Option<&IfacContext>,
) -> Result<(), ClientError> {
    for packet in parse_frames(rx_buf, Some(peer_addr), ifac) {
        if events_tx
            .send(ClientEvent::Packet {
                from: peer_addr,
                packet: Box::new(packet),
            })
            .await
            .is_err()
        {
            return Err(ClientError::PeerClosed);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AUDIT-4: a server that went away without a FIN (half-open TCP) leaves
    /// the client waiting for bytes that never come. The client gives up after
    /// the same idle limit the server keeps, and the supervisor reconnects.
    #[tokio::test(start_paused = true)]
    async fn a_silent_server_ends_the_client_connection_at_the_idle_limit() {
        let (client_side, _server_side) = tokio::io::duplex(1024);
        let (events_tx, _events_rx) = mpsc::channel(4);
        let (_out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(4);
        let peer: SocketAddr = "127.0.0.1:4242".parse().unwrap();
        let started = tokio::time::Instant::now();
        let exit = handle_client(client_side, peer, events_tx, &mut out_rx, None).await;
        assert!(
            matches!(exit, Err(ClientError::IdleTimeout { .. })),
            "{exit:?}"
        );
        assert_eq!(started.elapsed(), PEER_IDLE_TIMEOUT);
    }

    /// AUDIT-4: a server that stopped reading holds the client's write for at
    /// most the write limit.
    #[tokio::test(start_paused = true)]
    async fn a_server_that_never_reads_ends_the_client_connection() {
        let (client_side, _server_side) = tokio::io::duplex(16);
        let (events_tx, _events_rx) = mpsc::channel(4);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(4);
        out_tx.send(vec![0x5A; 256]).await.unwrap();
        let peer: SocketAddr = "127.0.0.1:4242".parse().unwrap();
        let exit = handle_client(client_side, peer, events_tx, &mut out_rx, None).await;
        assert!(
            matches!(exit, Err(ClientError::WriteTimeout { .. })),
            "{exit:?}"
        );
    }

    /// S6-A4c: marker распознаётся как PreauthFragment, marker снят.
    ///
    /// Тело обязано быть настоящим фрагментом: различитель двойной, и кадр из
    /// четырёх произвольных байт фрагментом больше не считается.
    #[test]
    fn preauth_marker_recognized_and_stripped() {
        let body = real_fragment_body();
        let mut frag = vec![PREAUTH_FRAG_MARKER];
        frag.extend_from_slice(&body);
        match try_parse_packet(&frag) {
            Some(IncomingPacket::PreauthFragment(got)) => {
                assert_eq!(got, body, "marker снят, тело сохранено");
            }
            other => panic!("ожидался PreauthFragment, получено {other:?}"),
        }
    }

    /// Кадр под маркером, но с занятым старшим байтом `total`, фрагментом НЕ
    /// считается: это вторая половина различителя, и без неё маркер `0x0A`
    /// перехватывал бы чужой мусор.
    #[test]
    fn the_marker_alone_is_not_enough_to_be_a_preauth_fragment() {
        let mut body = real_fragment_body();
        body[crate::preauth_frag::HS_ID_LEN + 2] = 0x01; // total ≥ 256 > MAX_FRAGMENTS
        let mut frag = vec![PREAUTH_FRAG_MARKER];
        frag.extend_from_slice(&body);
        assert!(
            !matches!(
                try_parse_packet(&frag),
                Some(IncomingPacket::PreauthFragment(_))
            ),
            "структурная половина различителя не работает"
        );
    }

    /// Пара `(packet_type, destination_type)` маркера не обслуживается ни
    /// одним армом разбора — трипвайр на случай, если такой арм заведут.
    ///
    /// Привязка к МЕХАНИЗМУ, а не к списку арм'ов: если пара станет
    /// разбираемой, кадр под маркером без структурных нулей вернёт `Some`, и
    /// рука покраснеет.
    #[test]
    fn the_marker_pair_is_parsed_by_no_arm() {
        let mut body = real_fragment_body();
        body[crate::preauth_frag::HS_ID_LEN + 2] = 0x01;
        let mut frag = vec![PREAUTH_FRAG_MARKER];
        frag.extend_from_slice(&body);
        assert!(
            try_parse_packet(&frag).is_none(),
            "пару маркера кто-то начал разбирать — выбор значения больше не безопасен"
        );
    }

    /// Минимальное валидное тело фрагмента: `[hs_id:16][seq:2][total:2][data]`,
    /// `seq = 0`, `total = 1`.
    fn real_fragment_body() -> Vec<u8> {
        let mut body = vec![0x11u8; crate::preauth_frag::HS_ID_LEN];
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&1u16.to_be_bytes());
        body.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
        body
    }

    /// Классический announce-flags-байт (0x01) НЕ перехватывается marker'ом.
    #[test]
    fn classical_flags_not_misparsed_as_preauth() {
        // 0x01 = announce-single; парсер пойдёт в AnnouncePacket-ветку (и
        // вернёт None на коротком вводе) — но НЕ в PreauthFragment.
        assert!(!matches!(
            try_parse_packet(&[0x01, 0x00]),
            Some(IncomingPacket::PreauthFragment(_))
        ));
    }
}
