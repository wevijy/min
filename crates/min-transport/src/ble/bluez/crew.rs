// SPDX-License-Identifier: Apache-2.0
//! The tasks of one radio, ended together.

use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::task::JoinSet;

/// TASK-647: every task of a radio, the ones a task or a BlueZ callback
/// starts later included. The tasks hold clones of it, so it never ends by
/// being dropped: the radio closes it.
#[derive(Clone)]
pub(super) struct Crew(Arc<Mutex<Option<JoinSet<()>>>>);

impl Default for Crew {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(Some(JoinSet::new()))))
    }
}

impl Crew {
    fn tasks(&self) -> MutexGuard<'_, Option<JoinSet<()>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Run `task` until it ends or the crew closes; a closed crew takes none.
    pub(super) fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        if let Some(tasks) = self.tasks().as_mut() {
            // Drop what the ended ones left.
            while tasks.try_join_next().is_some() {}
            tasks.spawn(task);
        }
    }

    /// Abort every task and take no more.
    pub(super) fn close(&self) {
        let tasks = self.tasks().take();
        drop(tasks);
    }

    /// [`Self::close`], and wait until they are gone.
    pub(super) async fn stop(&self) {
        let tasks = self.tasks().take();
        if let Some(mut tasks) = tasks {
            tasks.shutdown().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// A task that never ends by itself and starts another such one.
    async fn endless(crew: Crew, alive: Arc<()>) {
        let child = Arc::clone(&alive);
        crew.spawn(async move {
            let _held = child;
            std::future::pending::<()>().await;
        });
        let _held = alive;
        std::future::pending::<()>().await;
    }

    async fn running() -> (Crew, Arc<()>) {
        let crew = Crew::default();
        let alive = Arc::new(());
        crew.spawn(endless(crew.clone(), Arc::clone(&alive)));
        while Arc::strong_count(&alive) < 3 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        (crew, alive)
    }

    #[tokio::test]
    async fn stopping_ends_the_tasks_that_tasks_started() {
        let (crew, alive) = running().await;
        crew.stop().await;
        assert_eq!(Arc::strong_count(&alive), 1, "a task of the radio is left");
        crew.spawn(endless(crew.clone(), Arc::clone(&alive)));
        assert_eq!(Arc::strong_count(&alive), 1, "a stopped crew took a task");
    }

    #[tokio::test]
    async fn closing_ends_them_without_waiting() {
        let (crew, alive) = running().await;
        crew.close();
        tokio::time::timeout(Duration::from_secs(5), async {
            while Arc::strong_count(&alive) > 1 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("a task of the radio is left");
    }
}
