// SPDX-License-Identifier: Apache-2.0
use super::*;
use std::time::{Duration, Instant};

const LISTEN_ADDR: &str = "127.0.0.1:0";
/// How long a dropped start may take to leave no loop behind.
const ORPHAN_WINDOW: Duration = Duration::from_millis(500);
/// Lets a started loop spawn what it spawns before a reading.
const SETTLE: Duration = Duration::from_millis(300);
const POLL: Duration = Duration::from_millis(10);
const START_LIMIT: Duration = Duration::from_secs(10);

struct Stand {
    api: Arc<NodeApi>,
    dir: PathBuf,
}

impl Drop for Stand {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.dir).ok();
    }
}

fn stand() -> Stand {
    let dir = std::env::temp_dir().join(format!(
        "min-ffi-start-drop-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).expect("stand config dir");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).expect("NodeApi::new");
    api.identity_create("alice".into(), false)
        .expect("identity_create");
    Stand { api, dir }
}

/// The `NodeApi` itself plus the holders of one live loop (its `NodeContext`
/// and the node's transport wrapper); a live loop's reading is taken by the
/// control arm.
fn contexts(api: &NodeApi) -> usize {
    Arc::strong_count(&api.metrics)
}

/// Alive tasks on the runtime `node_loop` is spawned on.
fn loop_tasks(api: &NodeApi) -> usize {
    api.runtime_handle()
        .expect("NodeApi runtime")
        .metrics()
        .num_alive_tasks()
}

fn start(api: &NodeApi) -> impl std::future::Future<Output = Result<String, FfiError>> + '_ {
    api.start_listen("alice".into(), LISTEN_ADDR.into(), "delivery".into())
}

/// Time until no context and no loop task is left, or `None` after `limit`.
async fn wait_idle(api: &NodeApi, limit: Duration) -> Option<Duration> {
    let started = Instant::now();
    loop {
        if contexts(api) == 1 && loop_tasks(api) == 0 {
            return Some(started.elapsed());
        }
        if started.elapsed() >= limit {
            return None;
        }
        tokio::time::sleep(POLL).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_start_leaves_no_node_loop_behind() {
    let stand = stand();
    let api = &*stand.api;
    assert_eq!(
        (contexts(api), loop_tasks(api)),
        (1, 0),
        "idle before any start"
    );

    // Control: one completed start, then stop.
    tokio::time::timeout(START_LIMIT, start(api))
        .await
        .expect("control start timed out")
        .expect("control start");
    tokio::time::sleep(SETTLE).await;
    let (control_contexts, control_tasks) = (contexts(api), loop_tasks(api));
    api.stop().await.expect("control stop");
    let control_idle = wait_idle(api, Duration::from_secs(2)).await;
    println!(
        "ARM control contexts={control_contexts} loop_tasks={control_tasks} \
             idle_after_stop={control_idle:?}"
    );
    assert!(
        control_contexts >= 2 && control_tasks >= 1 && control_idle.is_some(),
        "instrument void: a live loop must read contexts >= 2 and loop_tasks >= 1, \
             and a stopped one must read idle"
    );

    // (a) A start dropped while it waits on a receiver lock. The test holds
    // `events_rx` the way an in-flight `recv_event` does. Once the
    // `NodeContext` exists, the only await points left in `finalize_start`
    // are the receiver locks, so seeing it between polls puts the future
    // there.
    let held = api.events_rx.lock().await;
    let mut pending = Box::pin(start(api));
    let deadline = Instant::now() + START_LIMIT;
    while contexts(api) < 2 {
        tokio::select! {
            biased;
            result = &mut pending => {
                panic!("start returned while events_rx was held: {result:?}")
            }
            () = tokio::time::sleep(POLL) => {}
        }
        assert!(
            Instant::now() < deadline,
            "the start never built its NodeContext"
        );
    }
    assert!(
        api.state.try_lock().is_err(),
        "the start must still hold the state guard when it is dropped"
    );
    let tasks_in_window = loop_tasks(api);
    drop(pending);
    drop(held);
    let state_is_none = api.state.lock().await.is_none();
    let idle_after_drop = wait_idle(api, ORPHAN_WINDOW).await;
    let (drop_contexts, drop_tasks) = (contexts(api), loop_tasks(api));
    // The receivers a dropped start may have published have no senders
    // left: reading them must look like an idle node, not hang or fail.
    let event_after_drop = tokio::time::timeout(Duration::from_secs(1), api.recv_event()).await;
    println!(
        "ARM a loop_tasks_in_window={tasks_in_window} state_is_none={state_is_none} \
             idle_after_drop={idle_after_drop:?} contexts={drop_contexts} loop_tasks={drop_tasks} \
             recv_event={event_after_drop:?}"
    );

    // (b) The next start after the drop.
    tokio::time::timeout(START_LIMIT, start(api))
        .await
        .expect("second start timed out")
        .expect("second start");
    tokio::time::sleep(SETTLE).await;
    let (second_contexts, second_tasks) = (contexts(api), loop_tasks(api));
    api.stop().await.expect("second stop");
    tokio::time::sleep(SETTLE).await;
    println!(
        "ARM b contexts={second_contexts} loop_tasks={second_tasks} \
             control_loop_tasks={control_tasks}; after stop contexts={} loop_tasks={}",
        contexts(api),
        loop_tasks(api)
    );

    assert!(
        state_is_none,
        "a dropped start must not leave RunState behind"
    );
    assert!(
        matches!(event_after_drop, Ok(Ok(None))),
        "recv_event after a dropped start must read as an idle node: {event_after_drop:?}"
    );
    assert!(
        idle_after_drop.is_some(),
        "a dropped start left a node_loop running: contexts={drop_contexts} \
             loop_tasks={drop_tasks} after {ORPHAN_WINDOW:?}"
    );
    assert!(
        second_contexts == control_contexts && second_tasks <= control_tasks,
        "the start after a dropped one must leave exactly one live loop: \
             contexts={second_contexts} (one loop read {control_contexts}), loop_tasks={second_tasks} \
             (one loop read {control_tasks})"
    );
}

/// `TCP-ACCEPT-LOOP-OUTLIVES-STOP`: `stop()` must release the listening
/// port, so the next start on the same address binds. No connection comes
/// in: the accept loop used to learn that its server was gone only from
/// the next inbound connection. The first start returning the bound
/// address is the control that the port was taken at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stopped_listener_restarts_on_the_same_port() {
    const RESTARTS: usize = 5;
    let stand = stand();
    let api = &*stand.api;
    // Not `LISTEN_ADDR`: between a stop and the next start an ephemeral
    // port is anyone's (TASK-412, see `free_port`).
    let listen = SocketAddr::from(([127, 0, 0, 1], free_port())).to_string();
    let addr = tokio::time::timeout(
        START_LIMIT,
        api.start_listen("alice".into(), listen, "delivery".into()),
    )
    .await
    .expect("first start timed out")
    .expect("first start");
    for cycle in 1..=RESTARTS {
        api.stop().await.expect("stop");
        let restarted = tokio::time::timeout(
            START_LIMIT,
            api.start_listen("alice".into(), addr.clone(), "delivery".into()),
        )
        .await
        .expect("restart timed out");
        println!("ARM restart cycle={cycle} addr={addr} result={restarted:?}");
        if let Err(e) = restarted {
            panic!("restart {cycle} on {addr} after stop() failed: {e:?}");
        }
    }
    api.stop().await.expect("final stop");
}

// `FFI-START-EARLY-AWAIT-ORPHANS`: a start dropped at an await BEFORE
// `finalize_start` (`prepare_node`, `serve`, `connect_persistent`), or at
// one of its locks once the transport exists, must not leave transport
// tasks behind either. `serve` and `connect_persistent` spawn those tasks
// on the caller's runtime, not on the `NodeApi` one, so these arms bring
// their own caller runtime and read its alive-task count next to the two
// counters above, plus the listening port or the peer's socket.

use std::future::Future;
use std::net::SocketAddr;
use std::task::Poll;
use tokio::io::AsyncReadExt;

/// How long a start must stay pending to count as stalled at an await.
const STALL: Duration = Duration::from_millis(200);
const SENTINEL: &str = "sentinel: prepare_node has not returned";

/// The caller's runtime. Its single blocking thread runs blocking jobs in
/// FIFO order, which lets a [`Blocker`] hold a start at a chosen
/// `spawn_blocking` await.
fn caller_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .expect("caller runtime")
}

/// Alive tasks on the caller's runtime: `serve`'s accept loop and a TCP
/// client's handler live there. Blocking jobs are not counted.
fn transport_tasks() -> usize {
    tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks()
}

/// Lowest port [`free_port`] picks: above the privileged range.
const FIXED_PORT_FLOOR: u16 = 1024;
/// Picks [`free_port`] tries before giving up.
const PORT_PICKS: usize = 64;

/// A port that is free now and that the kernel hands to no one by itself
/// (TASK-412). A `bind(0)` port comes from the ephemeral range, and once
/// the probe lets it go, any `bind(0)` or outgoing `connect` of another
/// process may get it: a foreign listener then reads as `bound`, a restart
/// or the start's own bind fails with `AddrInUse`. Measured with a foreign
/// `bind(0)` churn: 36 of 40 iterations of this file red. A port below
/// `ip_local_port_range` is taken only by an explicit bind.
fn free_port() -> u16 {
    let ephemeral_low = ephemeral_port_low();
    (0..PORT_PICKS)
        .map(|_| rand::random_range(FIXED_PORT_FLOOR..ephemeral_low))
        .find(|port| std::net::TcpListener::bind(("127.0.0.1", *port)).is_ok())
        .expect("no free port below the ephemeral range")
}

/// The low end of the kernel's ephemeral port range.
fn ephemeral_port_low() -> u16 {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .expect("ip_local_port_range")
        .split_whitespace()
        .next()
        .and_then(|low| low.parse().ok())
        .expect("ip_local_port_range low end")
}

/// `true` while a listener holds any of `addrs`: our own bind fails with
/// `AddrInUse`.
fn bound(addrs: &[SocketAddr]) -> bool {
    addrs
        .iter()
        .any(|addr| match std::net::TcpListener::bind(addr) {
            Ok(_probe) => false,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => true,
            Err(e) => panic!("the port probe on {addr} failed for another reason: {e}"),
        })
}

/// Sockets of this process whose SYN to `127.0.0.1:port` is still
/// unanswered (`/proc/net/tcp` state `02`, SYN_SENT). The table is the
/// whole machine's: matched on the port alone, a socket of another test or
/// session dialling the same port number on any host read as a second SYN
/// here (TASK-228), so the remote address and the socket inode must both
/// be ours.
fn syn_sent_to(port: u16) -> usize {
    syn_sent_sockets(port).len()
}

/// [`syn_sent_to`]'s sockets, inode to local address. Counted by inode, not
/// by line (TASK-326): the kernel prints `/proc/net/tcp` one page per
/// `read()` and resumes by an offset into a hash bucket, so a socket added
/// to that bucket between two reads prints the last line again. Measured
/// with loopback churn: one socket on two lines in 693 of 1839 reads.
fn syn_sent_sockets(port: u16) -> std::collections::BTreeMap<String, String> {
    let own = own_socket_inodes();
    let table = std::fs::read_to_string("/proc/net/tcp").expect("/proc/net/tcp");
    // `/proc/net/tcp` prints the IPv4 address as a little-endian word.
    let remote = format!("0100007F:{port:04X}");
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            let ours =
                cols.len() > 9 && cols[2] == remote && cols[3] == "02" && own.contains(cols[9]);
            ours.then(|| (cols[9].to_owned(), cols[1].to_owned()))
        })
        .collect()
}

/// Inodes of the sockets this process holds open.
fn own_socket_inodes() -> std::collections::HashSet<String> {
    std::fs::read_dir("/proc/self/fd")
        .expect("/proc/self/fd")
        .filter_map(|fd| std::fs::read_link(fd.ok()?.path()).ok())
        .filter_map(|target| {
            let inode = target
                .to_str()?
                .strip_prefix("socket:[")?
                .strip_suffix(']')?;
            Some(inode.to_owned())
        })
        .collect()
}

/// `prepare_node` overwrites the config fallback when it returns into the
/// start (with `None`: the stand has no `config.toml`), so a planted
/// sentinel tells whether it has returned.
fn plant_sentinel(api: &NodeApi) {
    *api.config_fallback.lock().expect("config_fallback") = Some(ConfigFallback {
        kind: SENTINEL.into(),
        detail: String::new(),
        path: String::new(),
    });
}

#[derive(Debug)]
struct Reading {
    state_held: bool,
    prepared: bool,
    contexts: usize,
    loop_tasks: usize,
    transport_tasks: usize,
    bound: bool,
    /// Who holds the ports of `addrs`, whoever it is: names the holder when
    /// `bound` reads true. Read only through `Debug`, in failure messages.
    #[allow(dead_code)]
    holders: Vec<String>,
}

fn reading(api: &NodeApi, addrs: &[SocketAddr]) -> Reading {
    Reading {
        state_held: api.state.try_lock().is_err(),
        prepared: api.config_fallback().is_none_or(|f| f.kind != SENTINEL),
        contexts: contexts(api),
        loop_tasks: loop_tasks(api),
        transport_tasks: transport_tasks(),
        bound: bound(addrs),
        holders: port_holders(addrs),
    }
}

/// Every socket on the machine whose local port is one of `addrs`' ports, as
/// `state local remote own`: `own` is whether this process holds it. The
/// `bound` probe sees a port held by anyone; this tells ours from a foreign
/// one (TASK-412).
fn port_holders(addrs: &[SocketAddr]) -> Vec<String> {
    let own = own_socket_inodes();
    let ports: Vec<String> = addrs.iter().map(|a| format!(":{:04X}", a.port())).collect();
    ["/proc/net/tcp", "/proc/net/tcp6"]
        .iter()
        .filter_map(|table| std::fs::read_to_string(table).ok())
        .flat_map(|table| {
            table
                .lines()
                .skip(1)
                .filter_map(|line| {
                    let cols: Vec<&str> = line.split_whitespace().collect();
                    let hit = cols.len() > 9 && ports.iter().any(|p| cols[1].ends_with(p.as_str()));
                    hit.then(|| {
                        format!(
                            "st={} local={} remote={} own={}",
                            cols[3],
                            cols[1],
                            cols[2],
                            own.contains(cols[9])
                        )
                    })
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Time until nothing of a start is left: no context, no loop, no
/// transport task, none of `addrs` bound. `None` after `limit`.
async fn wait_clean(api: &NodeApi, addrs: &[SocketAddr], limit: Duration) -> Option<Duration> {
    let started = Instant::now();
    loop {
        if contexts(api) == 1 && loop_tasks(api) == 0 && transport_tasks() == 0 && !bound(addrs) {
            return Some(started.elapsed());
        }
        if started.elapsed() >= limit {
            return None;
        }
        tokio::time::sleep(POLL).await;
    }
}

/// Poll `pending` until `reached()` holds; it must not complete first.
async fn drive_until<F>(pending: &mut F, what: &str, mut reached: impl FnMut() -> bool)
where
    F: Future + Unpin,
    F::Output: std::fmt::Debug,
{
    let deadline = Instant::now() + START_LIMIT;
    while !reached() {
        tokio::select! {
            biased;
            result = &mut *pending => panic!("the start returned before {what}: {result:?}"),
            () = tokio::time::sleep(POLL) => {}
        }
        assert!(Instant::now() < deadline, "the start never reached {what}");
    }
}

async fn poll_once<F: Future + Unpin>(pending: &mut F) -> Poll<F::Output> {
    std::future::poll_fn(|cx| Poll::Ready(std::pin::Pin::new(&mut *pending).poll(cx))).await
}

/// A completed start on `addr` after the dropped one, stopped again.
async fn restart_listen(api: &NodeApi, addr: SocketAddr) -> Result<String, FfiError> {
    let restarted = tokio::time::timeout(
        START_LIMIT,
        api.start_listen("alice".into(), addr.to_string(), "delivery".into()),
    )
    .await
    .expect("restart timed out");
    if restarted.is_ok() {
        api.stop().await.expect("stop after restart");
    }
    restarted
}

/// Holds the caller runtime's only blocking thread until released.
struct Blocker {
    started: tokio::sync::oneshot::Receiver<()>,
    release: std::sync::mpsc::Sender<()>,
    done: tokio::task::JoinHandle<()>,
}

impl Blocker {
    /// Queued behind every blocking job queued so far.
    fn queued() -> Self {
        let (started_tx, started) = tokio::sync::oneshot::channel();
        let (release, release_rx) = std::sync::mpsc::channel::<()>();
        let done = tokio::task::spawn_blocking(move || {
            let _ = started_tx.send(());
            let _ = release_rx.recv();
        });
        Self {
            started,
            release,
            done,
        }
    }

    /// Once it runs, every job queued before it has finished and every
    /// job queued after it waits.
    async fn wait_started(mut self) -> Self {
        (&mut self.started).await.expect("blocker started");
        self
    }

    async fn holding() -> Self {
        Self::queued().wait_started().await
    }

    async fn release(self) {
        let Self { release, done, .. } = self;
        drop(release);
        done.await.expect("blocker");
    }
}

/// Returns once every blocking job queued so far has run.
async fn drain_blocking() {
    Blocker::holding().await.release().await;
}

/// Dropped at `prepare_node`: its job is queued behind a blocker, so the
/// start holds the state guard and waits there. Nothing of the transport
/// exists yet; the queued job still runs after the drop.
#[test]
fn a_start_dropped_at_prepare_node_leaves_no_transport() {
    caller_runtime().block_on(async {
        let stand = stand();
        let api = &*stand.api;
        let addr = SocketAddr::from(([127, 0, 0, 1], free_port()));
        plant_sentinel(api);
        let held = Blocker::holding().await;
        let mut pending =
            Box::pin(api.start_listen("alice".into(), addr.to_string(), "delivery".into()));
        let stalled = tokio::time::timeout(STALL, &mut pending).await.is_err();
        let at = reading(api, &[addr]);
        assert!(
            stalled
                && at.state_held
                && !at.prepared
                && at.contexts == 1
                && at.loop_tasks == 0
                && !at.bound,
            "the start is not held at prepare_node: stalled={stalled} {at:?}"
        );

        drop(pending);
        held.release().await;
        drain_blocking().await;
        let clean = wait_clean(api, &[addr], ORPHAN_WINDOW).await;
        let after = reading(api, &[addr]);
        let restart = restart_listen(api, addr).await;
        println!(
            "ARM prepare_node at={at:?} clean_after={clean:?} after={after:?} \
                 restart={restart:?}"
        );
        assert!(
            clean.is_some(),
            "a start dropped at prepare_node left something behind: {after:?}"
        );
        assert!(
            restart.is_ok(),
            "the next start on {addr} failed: {restart:?}"
        );
    });
}

/// Dropped at `serve`: the address is a name, so `serve` resolves it on
/// the blocking pool, and that lookup is queued behind a blocker that
/// itself ran only after `prepare_node`'s job.
#[test]
fn a_start_dropped_at_serve_leaves_no_listener() {
    caller_runtime().block_on(async {
        let stand = stand();
        let api = &*stand.api;
        let port = free_port();
        let name = format!("localhost:{port}");
        let addrs: Vec<SocketAddr> = std::net::ToSocketAddrs::to_socket_addrs(&name)
            .expect("resolve localhost")
            .collect();
        plant_sentinel(api);
        let first = Blocker::holding().await;
        let mut pending =
            Box::pin(api.start_listen("alice".into(), name.clone(), "delivery".into()));
        // One poll: past the state lock, `prepare_node`'s job queued
        // behind `first`.
        assert!(
            poll_once(&mut pending).await.is_pending(),
            "the start returned while the blocking thread was held"
        );
        let second = Blocker::queued();
        first.release().await;
        // `second` runs after `prepare_node`'s job and holds the thread
        // for `serve`'s lookup.
        let second = second.wait_started().await;
        let stalled = tokio::time::timeout(STALL, &mut pending).await.is_err();
        let at = reading(api, &addrs);
        assert!(
            stalled
                && at.state_held
                && at.prepared
                && at.contexts == 1
                && at.loop_tasks == 0
                && !at.bound,
            "the start is not held at serve: stalled={stalled} {at:?}"
        );

        drop(pending);
        second.release().await;
        drain_blocking().await;
        let clean = wait_clean(api, &addrs, ORPHAN_WINDOW).await;
        let after = reading(api, &addrs);
        let restart = restart_listen(api, SocketAddr::from(([127, 0, 0, 1], port))).await;
        println!(
            "ARM serve addrs={addrs:?} at={at:?} clean_after={clean:?} after={after:?} \
                 restart={restart:?}"
        );
        assert!(
            clean.is_some(),
            "a start dropped at serve left something behind: {after:?}"
        );
        assert!(
            restart.is_ok(),
            "the next start on {name} failed: {restart:?}"
        );
    });
}

/// Dropped at `connect_persistent`: the peer listens with backlog 0 and a
/// filler connection it never accepts, so the kernel drops our SYN and the
/// connect waits with a socket in SYN_SENT.
#[test]
fn a_start_dropped_at_connect_leaves_no_client_task() {
    caller_runtime().block_on(async {
        let stand = stand();
        let api = &*stand.api;
        let socket = tokio::net::TcpSocket::new_v4().expect("peer socket");
        socket
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("peer bind");
        let peer = socket.listen(0).expect("peer listen");
        let peer_addr = peer.local_addr().expect("peer addr");
        let filler = std::net::TcpStream::connect(peer_addr).expect("filler connect");
        let filler_local = filler.local_addr().expect("filler addr");
        plant_sentinel(api);
        let mut pending =
            Box::pin(api.start_client("alice".into(), peer_addr.to_string(), "delivery".into()));
        drive_until(&mut pending, "a SYN to the peer", || {
            syn_sent_to(peer_addr.port()) > 0
        })
        .await;
        let stalled = tokio::time::timeout(STALL, &mut pending).await.is_err();
        let at = reading(api, &[]);
        let sockets = syn_sent_sockets(peer_addr.port());
        let syn_at = sockets.len();
        assert!(
            stalled
                && at.state_held
                && at.prepared
                && at.contexts == 1
                && at.loop_tasks == 0
                && syn_at == 1,
            "the start is not held at connect_persistent: stalled={stalled} \
                 syn_sent={syn_at} (inode -> local {sockets:?}, filler {filler_local}) {at:?}"
        );

        drop(pending);
        let clean = wait_clean(api, &[], ORPHAN_WINDOW).await;
        let syn_after = syn_sent_to(peer_addr.port());
        let after = reading(api, &[]);
        println!(
            "ARM connect at={at:?} syn_sent_at={syn_at} clean_after={clean:?} \
                 syn_sent_after={syn_after} after={after:?}"
        );
        assert!(
            clean.is_some() && syn_after == 0,
            "a start dropped at connect_persistent left something behind: \
                 syn_sent={syn_after} {after:?}"
        );
    });
}

/// Dropped at a receiver lock in `finalize_start`, after `serve` bound
/// the port: the `ServerHandle` goes with the future, and the accept loop
/// `serve` spawned must go with it.
#[test]
fn a_start_dropped_after_serve_leaves_no_listener() {
    caller_runtime().block_on(async {
        let stand = stand();
        let api = &*stand.api;
        let addr = SocketAddr::from(([127, 0, 0, 1], free_port()));
        let held = api.events_rx.lock().await;
        let mut pending =
            Box::pin(api.start_listen("alice".into(), addr.to_string(), "delivery".into()));
        drive_until(&mut pending, "its NodeContext", || contexts(api) == 2).await;
        let at = reading(api, &[addr]);
        assert!(
            at.state_held
                && at.contexts == 2
                && at.loop_tasks == 0
                && at.bound
                && at.transport_tasks == 1,
            "instrument void or not at the lock: a start past serve must hold the \
                 state guard, one NodeContext, the port and one accept task: {at:?}"
        );

        drop(pending);
        drop(held);
        let clean = wait_clean(api, &[addr], ORPHAN_WINDOW).await;
        let after = reading(api, &[addr]);
        let restart = restart_listen(api, addr).await;
        println!(
            "ARM after_serve at={at:?} clean_after={clean:?} after={after:?} \
                 restart={restart:?}"
        );
        assert!(
            clean.is_some(),
            "a start dropped after serve left its listener behind: {after:?}"
        );
        assert!(
            restart.is_ok(),
            "the next start on {addr} failed: {restart:?}"
        );
    });
}

/// Dropped at a receiver lock in `finalize_start`, after
/// `connect_persistent` connected: the client's handler must end and
/// close the connection, which the peer reads as EOF.
#[test]
fn a_start_dropped_after_connect_leaves_no_client_task() {
    caller_runtime().block_on(async {
        let stand = stand();
        let api = &*stand.api;
        let peer = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("peer bind");
        let peer_addr = peer.local_addr().expect("peer addr");
        let held = api.events_rx.lock().await;
        let mut pending =
            Box::pin(api.start_client("alice".into(), peer_addr.to_string(), "delivery".into()));
        drive_until(&mut pending, "its NodeContext", || contexts(api) == 2).await;
        let (mut peer_side, _) = tokio::time::timeout(START_LIMIT, peer.accept())
            .await
            .expect("peer accept timed out")
            .expect("peer accept");
        let at = reading(api, &[]);
        // Control: while the handler lives, the silent connection stays open.
        let mut byte = [0u8; 1];
        let live_read = tokio::time::timeout(STALL, peer_side.read(&mut byte)).await;
        assert!(
            at.state_held
                && at.contexts == 2
                && at.loop_tasks == 0
                && at.transport_tasks == 1
                && live_read.is_err(),
            "instrument void or not at the lock: {at:?} live_read={live_read:?}"
        );

        drop(pending);
        drop(held);
        let read = tokio::time::timeout(ORPHAN_WINDOW, peer_side.read(&mut byte)).await;
        let clean = wait_clean(api, &[], ORPHAN_WINDOW).await;
        let after = reading(api, &[]);
        println!(
            "ARM after_connect at={at:?} peer_read={read:?} clean_after={clean:?} \
                 after={after:?}"
        );
        assert!(
            matches!(read, Ok(Ok(0))) && clean.is_some(),
            "a start dropped after connect_persistent left its client behind: \
                 peer_read={read:?} {after:?}"
        );
    });
}
