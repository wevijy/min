// SPDX-License-Identifier: Apache-2.0
//! `RATCHET-TX-CANCEL-PANICS-ON-STOP`: awaiting the node loop's
//! `spawn_blocking` work.
//!
//! The loop hands its state (`Store`, `RatchetRegistry`) to a blocking task
//! and takes it back from the task's result, so it cannot go on without that
//! result. Two ways the result can be missing are different events and are
//! read differently:
//!
//! - **Panic** inside the task is a defect of the work itself. It propagates
//!   with its original payload, as before.
//! - **Cancellation** happens only to a task that has not started yet, and
//!   only by `JoinHandle::abort` or by the runtime shutting its blocking pool
//!   down (`tokio::task::spawn_blocking` docs). The loop never aborts these
//!   handles — each one is awaited where it is spawned — so cancellation means
//!   the runtime is stopping, and the loop's own task is dropped with it. The
//!   loop parks instead of panicking; nothing is left to run after it.

use tokio::task::JoinHandle;

/// Awaits a blocking task the node loop cannot continue without: its value,
/// its panic re-raised, or a park forever when the runtime cancelled it on
/// shutdown (see the module docs).
pub(crate) async fn join<T>(handle: JoinHandle<T>) -> T {
    match handle.await {
        Ok(value) => value,
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        Err(_) => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// A queued blocking task that is cancelled before it starts: the loop
    /// parks instead of panicking. The only blocking thread is held busy, so
    /// the second task is still queued when it is aborted; the proof it was
    /// cancelled and not merely slow is `is_cancelled` on a twin handle.
    #[test]
    fn a_blocking_task_cancelled_before_it_starts_parks_the_loop() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(1)
            .enable_time()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let (release, hold) = std::sync::mpsc::channel::<()>();
            let busy = tokio::task::spawn_blocking(move || hold.recv().ok());
            let queued = tokio::task::spawn_blocking(|| 7u8);
            queued.abort();
            let twin = tokio::task::spawn_blocking(|| 7u8);
            twin.abort();
            release.send(()).expect("the busy task is waiting");
            busy.await.expect("the busy task ends");
            assert!(
                twin.await.expect_err("never started").is_cancelled(),
                "scene: an aborted queued blocking task reads as cancelled"
            );
            let parked = tokio::spawn(async move {
                tokio::time::timeout(Duration::from_millis(100), join(queued)).await
            })
            .await;
            assert!(
                matches!(parked, Ok(Err(_))),
                "the loop parks on a cancelled task instead of panicking: {parked:?}"
            );
        });
    }

    /// A panic inside the task still surfaces, with its own payload: parking
    /// must not swallow a defect of the work.
    #[tokio::test]
    async fn a_panic_inside_the_task_still_surfaces() {
        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::spawn(join(tokio::task::spawn_blocking(|| -> u8 {
                panic!("cipher failed")
            }))),
        )
        .await
        .expect("a panic is not parked");
        let err = outcome.expect_err("the panic propagates");
        assert!(err.is_panic());
        let payload = err.into_panic();
        let text = payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default();
        assert!(text.contains("cipher failed"), "payload: {text}");
    }
}
