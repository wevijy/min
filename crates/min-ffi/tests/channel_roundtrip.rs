// SPDX-License-Identifier: Apache-2.0
//! A channel from the FFI surface the Android app uses —
//! alice creates and hosts a channel and publishes to it, bob finds it,
//! fetches its card and pulls the post.
//!
//! The scene is the production one: two real node loops over TCP loopback.

use min_ffi::{NodeApi, NodeEvent};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Events a single wait may skip before giving up.
const EVENT_BUDGET: usize = 200;
/// Time a single `recv_event` may take.
const EVENT_TIMEOUT: Duration = Duration::from_secs(10);
/// Announce every second and keep the card stamp cheap: the scene is about
/// the wiring, not the cost.
const CONFIG: &str = "[announce]\nself_interval_secs = 1\n[channels]\ncard_stamp_cost = 4\n";
const BODY: &str = "hello, channel";

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-channel-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    std::fs::write(p.join("config.toml"), CONFIG).unwrap();
    p
}

fn api_with_identity(name: &str) -> (Arc<NodeApi>, PathBuf) {
    let dir = temp_dir(name);
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create(name.to_string(), false).unwrap();
    (api, dir)
}

/// Wait for the first event `pick` maps to `Some`, skipping the rest.
async fn wait_for<T>(api: &NodeApi, mut pick: impl FnMut(&NodeEvent) -> Option<T>) -> Option<T> {
    for _ in 0..EVENT_BUDGET {
        match tokio::time::timeout(EVENT_TIMEOUT, api.recv_event()).await {
            Ok(Ok(Some(ev))) => {
                if let Some(hit) = pick(&ev) {
                    return Some(hit);
                }
            }
            _ => return None,
        }
    }
    None
}

/// Wait until bob's found channels hold `channel` and `done` holds for it.
async fn wait_discovered(
    api: &NodeApi,
    channel: &str,
    done: impl Fn(&min_ffi::DiscoveredChannelInfo) -> bool,
) -> Option<min_ffi::DiscoveredChannelInfo> {
    for _ in 0..EVENT_BUDGET {
        let found = api
            .channels_discovered("bob".to_string())
            .unwrap()
            .into_iter()
            .find(|c| c.channel_hex == channel && done(c));
        if found.is_some() {
            return found;
        }
        wait_for(api, |ev| {
            matches!(ev, NodeEvent::ChannelDiscoveryChanged).then_some(())
        })
        .await?;
    }
    None
}

#[test]
fn a_channel_created_on_one_node_is_read_on_another() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let (alice, alice_dir) = api_with_identity("alice");
    let (bob, bob_dir) = api_with_identity("bob");

    rt.block_on(async {
        let addr = alice
            .start_listen(
                "alice".to_string(),
                "127.0.0.1:0".to_string(),
                "delivery".to_string(),
            )
            .await
            .expect("alice listen");
        bob.start_client("bob".to_string(), addr, "delivery".to_string())
            .await
            .expect("bob client");

        let channel = alice
            .channel_create(
                "alice".to_string(),
                "news".to_string(),
                "the scene's channel".to_string(),
                false,
                true,
            )
            .await
            .expect("channel_create");
        let hosted = wait_for(&alice, |ev| match ev {
            NodeEvent::ChannelHosted { channel_hex } => Some(channel_hex.clone()),
            NodeEvent::ChannelHostRefused { reason } => panic!("host refused: {reason}"),
            _ => None,
        })
        .await;
        assert_eq!(hosted.as_deref(), Some(channel.as_str()));
        let listed = alice.channels_hosted("alice".to_string()).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "news");

        let before_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        alice
            .channel_publish("alice".to_string(), channel.clone(), BODY.to_string())
            .await
            .expect("channel_publish");
        let seq = wait_for(&alice, |ev| match ev {
            NodeEvent::ChannelPostPublished {
                channel_hex, seq, ..
            } if *channel_hex == channel => Some(*seq),
            NodeEvent::ChannelPostRefused { reason, .. } => panic!("post refused: {reason}"),
            _ => None,
        })
        .await;
        // TASK-405: the seq is no lower than the wall clock in ms.
        assert!(
            seq.is_some_and(|seq| seq >= before_ms),
            "seq {seq:?}, published after {before_ms} ms"
        );

        // The host cannot pull from itself; it reads its posts from its store.
        let own = alice
            .channel_hosted_posts("alice".to_string(), channel.clone())
            .await
            .expect("channel_hosted_posts");
        let own: Vec<_> = own.iter().map(|p| p.body.as_str()).collect();
        assert_eq!(own, [BODY]);

        // Before the card is fetched bob has nothing to check the posts
        // against, and the pull is refused on the spot.
        let without_card = bob
            .channel_pull("bob".to_string(), channel.clone(), Vec::new(), None)
            .await;
        assert!(without_card.is_err(), "a pull without a card went out");

        let announced = wait_discovered(&bob, &channel, |_| true)
            .await
            .expect("bob never heard the channel announce");
        bob.channel_fetch_card(channel.clone(), announced.card_hash_hex.clone())
            .await
            .expect("channel_fetch_card");
        wait_discovered(&bob, &channel, |c| c.has_card)
            .await
            .expect("bob never got the card");

        bob.channel_pull("bob".to_string(), channel.clone(), Vec::new(), None)
            .await
            .expect("channel_pull");
        let pulled = wait_for(&bob, |ev| match ev {
            NodeEvent::ChannelPostsPulled {
                channel_hex,
                posts,
                rejected,
                ..
            } if *channel_hex == channel => Some((posts.clone(), *rejected)),
            NodeEvent::ChannelPullFailed { reason, .. } => panic!("pull failed: {reason}"),
            _ => None,
        })
        .await
        .expect("no ChannelPostsPulled");
        assert_eq!(pulled.1, 0, "posts rejected");
        let bodies: Vec<_> = pulled.0.iter().map(|p| p.body.as_str()).collect();
        assert_eq!(bodies, [BODY]);

        bob.stop().await.expect("bob stop");
        alice.stop().await.expect("alice stop");
    });
    let _ = std::fs::remove_dir_all(alice_dir);
    let _ = std::fs::remove_dir_all(bob_dir);
}
