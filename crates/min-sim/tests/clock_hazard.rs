// SPDX-License-Identifier: Apache-2.0
//! SIM-2 P0.5 — the risk "paused clocks ↔ `spawn_blocking`": **closed by mechanism**.
//!
//! The simulator runs the real `node_loop`, which offloads SQLite and part of the crypto
//! to `tokio::task::spawn_blocking` (28 sites in `min-node/src/node.rs`).
//! The blocking pool runs on REAL threads, while the simulator's clocks are
//! virtual and **wind themselves forward** when the runtime is idle. The worry
//! was this: the more nodes, the more often the runtime finds itself "idle"
//! while waiting for blocking work, and virtual time runs ahead, setting
//! the Tier A ceiling before memory does.
//!
//! The measurement (these tests) showed the opposite: tokio **accounts for unfinished
//! `spawn_blocking`** and does no jump with them: the jump is exactly 0.
//! The danger is not the blocking pool but a wake-up OUTSIDE it: a raw
//! `std::thread::spawn` + channel gives a jump to the whole nearest deadline
//! (in the control below it is an hour).
//!
//! **Hence the simulator's invariant:** any blocking work on a node's path
//! must go through `spawn_blocking`. A raw thread whose result a runtime task awaits
//! turns all latencies in the run into fiction, silently,
//! without a single warning. At the moment of P0.5 in `min-node`/`min-store`/
//! `min-transport` there are no raw `thread::spawn`s.
//!
//! # `SIM-GATE-LOAD-SENSITIVITY`: the tail is unreliable, but the clocks have nothing to do with it
//!
//! **The measurement of 2026-08-06 refuted the mechanism that stood here since 2026-08-05.**
//! It was recorded as: "the clocks jump at once to the nearest deadline; whether
//! the runtime is idle or not is decided by the OS scheduler, so real time flows into the
//! model". The probe
//! [`blocking_roundtrips_never_leak_fast_forward`] hits exactly this spot, under
//! conditions more favourable than the scene (a single deadline: an hour, so the cost
//! of any lost race is maximal and visible), and gives **0 ns of leak over
//! ~24 000 joints of blocking work**. No jump across unfinished work
//! exists: tokio's inhibit (`BlockingSchedule::new` → `Clock::inhibit_auto_advance`,
//! released in `release`) holds tightly.
//!
//! **The load axis was not confirmed either.** 2×2 (metronome × 32 spinning
//! processes), `ble_crowd` N=5, seeds 1..3, 72 runs with one binary in one
//! window: the spread of `p95` under load and without it is indistinguishable
//! (Brown-Forsythe/Mann-Whitney `p = 0.97`).
//!
//! **The tail still cannot be trusted, for another reason, and it is not fixed.**
//! On 132 runs at a FIXED seed, `p95` wanders 6.3–48.4 s, and this is a
//! readable quantity: `p95` sits on the 30-second wall of
//! `PQ_BUNDLE_PULL_TTL`, and which side of it the 95-percentile lands on
//! is decided by the counter `node.pq_pull_timeout_handshake`: how many bundle pulls
//! died at the handshake. Median `p95` by this counter: 0 → 31.0 s,
//! 1 → 32.0 s, 2 → 34.0 s, 3 → 35.0 s, 4 → 38.0 s, 5 → 48.4 s; of 10 runs
//! with `p95` below the wall, 6 have the counter at zero. The counter itself at a fixed
//! seed wanders 0..5, because the run is not byte-deterministic
//! (`SIM-DET-RNG`: `OsRng` in the crypto layer + the `HashMap` order): the same thing
//! is seen in `transport.lost` (±13%) and `bytes_on_wire` (±11%) at the same seed.
//!
//! Practical consequence: **do not publish `p95` from min-sim**: not
//! because the instrument is broken, but because it is a percentile on a step.
//! Publish the counter that explains it instead. `p50` (39 ms in all 132
//! runs, to the millisecond) and delivery/air occupancy are not affected.

// Printing to stdout/stderr here is the PURPOSE of the file (binary/example/test), not
// a debug trace. The rule "only tracing in libraries" (the workspace lint
// print_stdout) does not apply to it, so it is lifted per-file, not globally.
#![allow(clippy::print_stdout, clippy::print_stderr)]
// `std::thread::sleep` here is the SUBJECT of the test, not a violation of the rule: the file
// measures how blocking sleep inside `spawn_blocking`, and outside it, affects the
// simulator's virtual clocks. The workspace ban (clippy.toml,
// disallowed-methods) is lifted per-file for this file for exactly that reason.
#![allow(clippy::disallowed_methods)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// An hour of virtual time: deliberately more than any plausible latency
/// in a scene, so a jump to it cannot be confused with anything.
const FAR_DEADLINE: Duration = Duration::from_secs(3600);
/// How long blocking work occupies a REAL thread.
const BLOCKING_WORK: Duration = Duration::from_millis(50);

/// Hang the single distant timer: this is the deadline to which the clocks
/// will jump if the runtime considers itself idle.
async fn arm_far_timer() -> tokio::task::JoinHandle<()> {
    let h = tokio::spawn(async {
        tokio::time::sleep(FAR_DEADLINE).await;
    });
    // Give the task time to reach its timer, otherwise there is no deadline yet.
    tokio::task::yield_now().await;
    h
}

/// Probe `SIM-GATE-LOAD-SENSITIVITY`: how many times in a row one must go to
/// the blocking pool to catch a jump. A single wait certainly does not
/// catch it (the neighbouring test below gives exactly 0), so the suspect was
/// the JOINT of two blocking works: the moment when the count of live `spawn_blocking`
/// touches zero and the runtime is entitled to consider itself idle.
const PROBE_ROUNDTRIPS: usize = 2_000;
/// How many tasks go to the pool at the same time. The order in which results arrive is set by
/// the OS scheduler, i.e. exactly the input because of which the run
/// was suspected of depending on the machine.
const PROBE_TASKS: usize = 4;
/// Blocking work must take REAL time: an instantaneous one closes
/// before the runtime manages to find itself idle, and the joint for the sake of which
/// the probe was set up simply does not occur.
const PROBE_BLOCKING: Duration = Duration::from_micros(100);

/// A distant deadline that does NOT disappear: the loop task re-hangs the timer
/// anew. Without this the first jump would eat the single deadline, and
/// the second would be invisible: we need a COUNTER, not a fact.
fn arm_repeating_far_timer() -> tokio::task::JoinHandle<()> {
    tokio::spawn(async {
        loop {
            tokio::time::sleep(FAR_DEADLINE).await;
        }
    })
}

/// How much virtual time leaked over `PROBE_ROUNDTRIPS` trips into
/// the blocking pool. The honest answer is zero: blocking work of virtual
/// time costs nothing. Whatever accumulated is a jump that should not have
/// been, and the cost of each such jump equals the distance to the nearest deadline.
async fn leaked_fast_forward() -> Duration {
    let far = arm_repeating_far_timer();
    tokio::task::yield_now().await;

    let t0 = tokio::time::Instant::now();
    let mut tasks = Vec::with_capacity(PROBE_TASKS);
    for _ in 0..PROBE_TASKS {
        tasks.push(tokio::spawn(async {
            for _ in 0..PROBE_ROUNDTRIPS {
                tokio::task::spawn_blocking(|| std::thread::sleep(PROBE_BLOCKING))
                    .await
                    .expect("blocking-задача не паникует");
            }
        }));
    }
    for t in tasks {
        t.await.expect("проба не паникует");
    }
    let leaked = t0.elapsed();
    far.abort();
    leaked
}

/// **The suspected mechanism `SIM-GATE-LOAD-SENSITIVITY`, checked
/// directly, and not confirmed.**
///
/// The hypothesis was: at the joint of two blocking works the runtime manages to consider
/// itself
/// idle and jumps AT ONCE to the nearest deadline, and the result arriving right after
/// runs a whole jump's length later. The conditions here are deliberately
/// more favourable than the scene: the single deadline is an HOUR (in the scene the nearest
/// deadline
/// is almost always close, so the cost of losing there is small by construction), the timer
/// is re-hung so that leaks are counted, not lost after the first one.
///
/// Measurement 2026-08-06: **exactly 0 ns** of leak over 8000 trips into the pool (and as many
/// at `PROBE_TASKS = 1`, and with instantaneous blocking work instead of
/// hundred-microsecond one): ~24 000 joints in total, not one jump. The mechanism
/// is absent at this point; the instability of the tail in the scene is explained not by
/// clocks, but
/// by the determinism ceiling (`SIM-DET-RNG`), see the module header.
///
/// The test holds this zero as an invariant: it fails if tokio stops
/// counting unfinished `spawn_blocking` or if a wake-up outside the pool
/// creeps onto the node's path. `cargo test -p min-sim --test clock_hazard --
/// --nocapture` prints the measured value.
#[tokio::test(start_paused = true)]
async fn blocking_roundtrips_never_leak_fast_forward() {
    let leaked = leaked_fast_forward().await;
    eprintln!(
        "утечка перемотки за {} походов в блокирующий пул: {leaked:?}",
        PROBE_ROUNDTRIPS * PROBE_TASKS,
    );
    assert_eq!(
        leaked,
        Duration::ZERO,
        "виртуальные часы уехали на {leaked:?} за {} стыков блокирующих работ \
         (= {:.2} ближайшего дедлайна). Это значит, что рантайм счёл себя \
         простаивающим при незавершённой работе, и ВСЕ задержки прогонов \
         симулятора снова под вопросом",
        PROBE_ROUNDTRIPS * PROBE_TASKS,
        leaked.as_secs_f64() / FAR_DEADLINE.as_secs_f64(),
    );
}

/// The main invariant: waiting on `spawn_blocking` does NOT move the virtual clocks.
/// While it holds, latencies in large runs can be trusted.
#[tokio::test(start_paused = true)]
async fn awaiting_spawn_blocking_does_not_advance_virtual_clock() {
    let far = arm_far_timer().await;

    let t0 = tokio::time::Instant::now();
    tokio::task::spawn_blocking(|| std::thread::sleep(BLOCKING_WORK))
        .await
        .unwrap();
    let jumped = t0.elapsed();
    far.abort();

    assert_eq!(
        jumped,
        Duration::ZERO,
        "виртуальные часы ушли на {jumped:?}, пока шла блокирующая работа — \
         значит все задержки в прогонах симулятора недостоверны"
    );
}

/// Degeneracy control. Without it the previous test proves nothing:
/// "no jump" could mean that the jump never fires at all.
///
/// The same setup, but the wake-up comes from a RAW thread via a oneshot:
/// the runtime knows nothing about such a source and considers itself idle.
/// Here the jump must exist, and it is also the cost of violating the module's invariant.
#[tokio::test(start_paused = true)]
async fn control_raw_thread_wakeup_does_advance_virtual_clock() {
    let far = arm_far_timer().await;

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        std::thread::sleep(BLOCKING_WORK);
        let _ = tx.send(());
    });

    let t0 = tokio::time::Instant::now();
    rx.await.unwrap();
    let jumped = t0.elapsed();
    far.abort();

    assert!(
        jumped >= FAR_DEADLINE,
        "контроль не сработал: прыжок {jumped:?} < {FAR_DEADLINE:?}. \
         Перемотка вообще не воспроизводится — значит соседний тест \
         про spawn_blocking ничего не доказывает, пробу надо чинить"
    );
}

/// The second line of defence: while the runtime has READY work, there is no jump
/// regardless of the wake-up source. That is exactly why a multi-node run
/// is distorted LESS than a small one: the network almost always has something to run.
/// This cannot be relied on (in the pauses between announce waves the runtime is empty),
/// but scale does not amplify the risk: contrary to the original P0.5 hypothesis.
#[tokio::test(start_paused = true)]
async fn busy_runtime_does_not_advance_virtual_clock() {
    let far = arm_far_timer().await;

    // `SIM-CLOCK-HAZARD-RELEASE-ONLY`: the runtime's busyness is held by a FLAG, and
    // not by a count of iterations.
    //
    // The former revision ran exactly 100 000 `yield_now()` and silently relied
    // on them outliving `BLOCKING_WORK` (50 ms of real sleep). This
    // is a race with the optimizer and with the machine's speed: if the spins finish
    // before the sleep, the runtime empties BEFORE `rx` arrives, tokio legitimately
    // advances the clocks to the distant timer, and the test goes red, breaking nothing
    // at all. This is exactly what the backlog line was filed for ("red in
    // release, green in debug").
    //
    // The flag removes the premise entirely: the spinner is busy until we say stop,
    // however long the sleep lasts and however fast the spins run.
    let spinning = Arc::new(AtomicBool::new(true));
    let spin = tokio::spawn({
        let spinning = Arc::clone(&spinning);
        async move {
            while spinning.load(Ordering::Relaxed) {
                tokio::task::yield_now().await;
            }
        }
    });

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        std::thread::sleep(BLOCKING_WORK);
        let _ = tx.send(());
    });

    let t0 = tokio::time::Instant::now();
    rx.await.unwrap();
    let jumped = t0.elapsed();
    spinning.store(false, Ordering::Relaxed);
    far.abort();
    spin.abort();

    assert_eq!(
        jumped,
        Duration::ZERO,
        "часы ушли на {jumped:?} при занятом рантайме"
    );
}
