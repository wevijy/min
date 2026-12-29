// SPDX-License-Identifier: Apache-2.0
//! TASK-363: group delivery of a run, from the schedule's `group_create` and
//! `group_send` against the members' `GroupMessageReceived`.
//!
//! Until now a group scene told only what the group cost on the air: the
//! harness issued the posts and nobody counted who got them. The report
//! counts each (post, member) pair once: a post to seven members is seven
//! expected deliveries, and its latency is taken at each member's first copy.
//!
//! A post the harness could not issue — the sender has no group yet, because
//! the invite has not converged — is `skipped`, and its recipients stay in
//! `expected`: for the person who wrote it, it did not arrive.

use std::collections::HashMap;

use serde::Serialize;

use crate::net::NodeId;
use crate::report::LatencyStats;

/// Marker prefix of a group post (`g-<who>-<at_ms>`, see the schedule executor).
pub(crate) const GROUP_MARKER_PREFIX: &str = "g-";

/// One post of the schedule: who sent it, when, to whom.
#[derive(Debug, Clone)]
struct Post {
    /// Marker of the post; `None` when it was skipped.
    id: Option<String>,
    at_ms: u64,
    recipients: Vec<NodeId>,
}

/// Group posts of one run and their arrivals, filled while the run goes.
#[derive(Debug, Default)]
pub(crate) struct GroupLedger {
    /// Each `group_create` as its whole membership, owner first.
    groups: Vec<Vec<NodeId>>,
    posts: Vec<Post>,
    /// First arrival of a marker at a node, virtual ms.
    arrivals: HashMap<(String, NodeId), u64>,
}

impl GroupLedger {
    /// The owner created a group with `members`.
    pub(crate) fn created(&mut self, owner: NodeId, members: &[NodeId]) {
        let mut all = vec![owner];
        all.extend(members.iter().copied().filter(|m| *m != owner));
        self.groups.push(all);
    }

    /// `who` posts at `at_ms`; `id` is the marker, `None` when the post was
    /// skipped. The recipients are the rest of the latest group that has
    /// `who` in it; a sender in no group expects nobody.
    pub(crate) fn posted(&mut self, who: NodeId, id: Option<String>, at_ms: u64) {
        let recipients = self
            .groups
            .iter()
            .rev()
            .find(|g| g.contains(&who))
            .map(|g| g.iter().copied().filter(|m| *m != who).collect())
            .unwrap_or_default();
        self.posts.push(Post {
            id,
            at_ms,
            recipients,
        });
    }

    /// `node` decrypted a group post carrying `marker` at `at_ms`; only the
    /// first copy counts.
    pub(crate) fn arrived(&mut self, marker: &str, node: NodeId, at_ms: u64) {
        self.arrivals
            .entry((marker.to_string(), node))
            .or_insert(at_ms);
    }

    /// The report; `None` when the run posted nothing to a group.
    pub(crate) fn report(&self) -> Option<GroupReport> {
        if self.posts.is_empty() {
            return None;
        }
        let mut expected = 0u64;
        let mut latencies_ms = Vec::new();
        for post in &self.posts {
            expected += post.recipients.len() as u64;
            let Some(id) = &post.id else { continue };
            for node in &post.recipients {
                if let Some(at) = self.arrivals.get(&(id.clone(), *node)) {
                    latencies_ms.push(at.saturating_sub(post.at_ms));
                }
            }
        }
        let delivered = latencies_ms.len() as u64;
        Some(GroupReport {
            posts: self.posts.len() as u64,
            skipped: self.posts.iter().filter(|p| p.id.is_none()).count() as u64,
            expected,
            delivered,
            delivery_ratio: if expected == 0 {
                0.0
            } else {
                delivered as f64 / expected as f64
            },
            latency: LatencyStats::from_samples(&latencies_ms),
        })
    }
}

/// Group delivery of a run (`summary.group`, schema 7).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct GroupReport {
    /// `group_send` actions of the schedule, skipped ones included.
    pub posts: u64,
    /// Posts not issued: the sender had no group yet.
    pub skipped: u64,
    /// (post, member other than the sender) pairs, skipped posts included.
    pub expected: u64,
    /// Pairs whose member decrypted the post, each counted once.
    pub delivered: u64,
    /// `delivered / expected`; `0.0` when nothing was expected.
    pub delivery_ratio: f64,
    /// Post-to-first-copy latency over the delivered pairs, virtual ms.
    pub latency: Option<LatencyStats>,
}

#[cfg(test)]
mod tests;
