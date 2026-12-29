// SPDX-License-Identifier: Apache-2.0
//! Device exports of `NodeApi`: the DEK lock, background delivery and resend, profile status, the power state, and the BLE bridge to the platform radio.
//!
//! Moved out of `lib.rs` verbatim (TASK-167 row J).

use super::*;

#[uniffi::export(async_runtime = "tokio")]
impl NodeApi {
    /// SEC-9: APPLOCK lock — zero the DEK heap copy AND lock the
    /// live `min_store::Store` in `node_loop`. Idempotent.
    /// Caller (Kotlin `AppContainer.lock`) must ALWAYS call this method,
    /// even if the process is not active: zeroing self.dek = honest accounting
    /// (the DEK does not survive a locked-screen seizure ⇒ at-rest Tier-2 intact).
    /// `NotRunning` is NOT fatal — the caller ignores it (no live node_loop → no
    /// reactive path that needs gating).
    ///
    /// SEC-9 dispatch-race (accepted residual, 2026-07-15): `store.lock()`
    /// fires only when `node_loop` drains `DekLock`, therefore the DEK
    /// stays in RAM for the length of the command-dispatch window after returning from here
    /// (the bound = loop drain latency; longer under a long inbound `.await`).
    /// This is NOT an at-rest leak: writes in the window go through `seal_col` (sealed
    /// by the live DEK, Tier-2); on-disk confidentiality is identical to the post-lock spool.
    /// The remainder = marginal RAM residency of the DEK against a live RAM-extraction
    /// adversary who would equally seize the device *unlocked* (max
    /// residency); a process kill is covered by the `Zeroizing` Drop. A zero-window fix
    /// (a shared `AtomicBool` in seal/open) is disproportionate — the writes are already
    /// encrypted.
    pub async fn lock_dek(&self) -> Result<(), FfiError> {
        // First zero the FFI-side copy (sync), so that any future
        // dek_unlocked() returns DekLocked. The Mutex lock is short; replacing
        // with `Locked` drops the `Zeroizing` ⇒ the key is wiped.
        // TASK-302: a poisoned mutex is locked all the same — it used to keep
        // the key and answer `Ok`. The state is known again, so the poison
        // is cleared.
        *self
            .dek
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = DekState::Locked;
        self.dek.clear_poison();
        // Then signal the live node_loop (if running). NotRunning =
        // best-effort: the caller wanted the lock anyway — the heap copy is already wiped.
        // TASK-503 (1): reliable `send().await`, as `unlock_dek` does. `try_send`
        // dropped the lock on a full buffer, and the live store stayed open in the
        // background while this side already answered DekLocked: it failed open.
        let guard = self.state.lock().await;
        if let Some(state) = guard.as_ref() {
            state
                .commands_tx
                .send(CoreCommand::DekLock)
                .await
                .map_err(|_| FfiError::NotRunning)?;
        }
        Ok(())
    }

    /// SEC-9: APPLOCK unlock — restore the DEK and unlock the live Store.
    /// The caller passes the DEK as bytes (Kotlin re-unseals it from the Keystore). Length
    /// exactly 32 = AES-256 (red line); any other size → Err.
    pub async fn unlock_dek(&self, dek: Vec<u8>) -> Result<(), FfiError> {
        // SEC-4-cleanup #2: wrap the FFI input in Zeroizing, so that the Vec
        // heap buffer is zeroized on drop (the FFI-border plaintext DEK).
        let dek = Zeroizing::new(dek);
        let dek_arr = <[u8; 32]>::try_from(dek.as_slice())
            .map_err(|_| FfiError::InvalidArgument("SEC-9 DEK must be exactly 32 bytes".into()))?;
        // First restore the FFI-side copy (sync), so that dek_copy()
        // returns Some.
        if let Ok(mut guard) = self.dek.lock() {
            *guard = DekState::Unlocked(Zeroizing::new(dek_arr));
        }
        // Then signal the live node_loop. NotRunning = best-effort.
        // PROD-FFI-DROP-PATHS: reliable `send().await`, NOT `try_send` — losing
        // DekUnlock on a full buffer would leave the store locked ⇒ dropping all
        // inbound. node_loop drains commands_rx independently of `self.state`
        // (we hold it here) ⇒ backpressure, without deadlock.
        let guard = self.state.lock().await;
        if let Some(state) = guard.as_ref() {
            state
                .commands_tx
                .send(CoreCommand::DekUnlock {
                    dek: dek_arr.into(),
                })
                .await
                .map_err(|_| FfiError::NotRunning)?;
        }
        Ok(())
    }

    /// FT-net4 bug-2/7 (sealed inbound spool, M3): the Privacy toggle "Background
    /// delivery". `true` ⇒ inbound messages while the DEK is locked accumulate in the
    /// sealed spool and are delivered on unlock (`drain_inbound_spool`); `false` ⇒ the previous
    /// hard lock (drop). Android is the source of truth (prefs
    /// `KEY_BACKGROUND_DELIVERY`); re-push at every node start + on change of the
    /// toggle. Fire-and-forget, modeled on `lock_dek`; NotRunning =
    /// best-effort (the node will pick it up on the next re-push at startup).
    pub async fn set_background_delivery(&self, enabled: bool) -> Result<(), FfiError> {
        let guard = self.state.lock().await;
        if let Some(state) = guard.as_ref() {
            state
                .commands_tx
                .try_send(CoreCommand::SetBackgroundDelivery { enabled })
                .map_err(|e| match e {
                    mpsc::error::TrySendError::Full(_) => {
                        FfiError::Transport("command buffer full".to_string())
                    }
                    mpsc::error::TrySendError::Closed(_) => FfiError::NotRunning,
                })?;
        }
        Ok(())
    }

    /// MSGR-DELIVERY (SIM-FIND-8): manual retry of an undelivered message.
    ///
    /// Revives an EXISTING queue row by `send_id` — the same bubble in the
    /// UI, the same transport as the original. Previously the "Retry" button called
    /// the ordinary `send_lxmf`, so a retry of a secure message silently went out
    /// via the opportunistic path. The status will arrive as ordinary `SendReceipt` events.
    pub async fn outbox_resend(&self, send_id: String) -> Result<(), FfiError> {
        self.dispatch_command(CoreCommand::ResendOutbox { send_id })
            .await
    }

    /// TASK-502 (1): the retry of [`Self::outbox_resend`] when it refused
    /// with `NotRunning`, as `queue_lxmf_offline` is for `send_lxmf`: the
    /// row in `identity`'s store is revived directly
    /// (`Store::outbox_revive_for_resend`), and the node's next start sends
    /// it. `false` when no row was revived (unknown or already delivered).
    /// `AlreadyRunning` when a node runs: then [`Self::outbox_resend`] is
    /// the path.
    pub async fn outbox_resend_offline(
        &self,
        identity: String,
        send_id: String,
    ) -> Result<bool, FfiError> {
        // Held through the store write: a start in between would load the
        // outbox the write is about to change.
        let guard = self.state.lock().await;
        if guard.is_some() {
            return Err(FfiError::AlreadyRunning);
        }
        let revived = self
            .store_direct(&identity, "outbox_resend_offline", move |store| {
                store.outbox_revive_for_resend(&send_id, min_store::now_ms())
            })
            .await?;
        drop(guard);
        Ok(revived.is_some())
    }

    /// MSGR-DELIVERY (SIM-FIND-8): the Privacy toggle "Resend in background" —
    /// the mirror of [`Self::set_background_delivery`] for OUTGOING messages. `true` ⇒
    /// the queue of unconfirmed messages is resent even when the app is
    /// minimized (the stored ciphertext is forwarded, the device DEK is not needed);
    /// `false` ⇒ retries wait for the app to be returned to. Android is the source of
    /// truth (prefs), re-push at node start + on change of the toggle.
    /// Fire-and-forget, like its neighbour.
    pub async fn set_background_resend(&self, enabled: bool) -> Result<(), FfiError> {
        let guard = self.state.lock().await;
        if let Some(state) = guard.as_ref() {
            state
                .commands_tx
                .try_send(CoreCommand::SetBackgroundResend { enabled })
                .map_err(|e| match e {
                    mpsc::error::TrySendError::Full(_) => {
                        FfiError::Transport("command buffer full".to_string())
                    }
                    mpsc::error::TrySendError::Closed(_) => FfiError::NotRunning,
                })?;
        }
        Ok(())
    }

    /// TASK-929: hand the storage node the app chose
    /// ([`Self::set_propagation_node_hex`]) to the running node. Transports
    /// switch without a restart (TASK-477, TASK-613), so no `start_*` follows
    /// the choice and nothing else would tell the node. Without a node running
    /// there is nothing to do: the next start reads the choice.
    pub async fn apply_propagation_node(&self) -> Result<(), FfiError> {
        let path = self.config_dir.join(NODE_CONFIG_FILE);
        let (config, _) = tokio::task::spawn_blocking(move || Self::load_config_reporting(&path))
            .await
            .map_err(|e| FfiError::Io(format!("apply_propagation_node join: {e}")))?;
        let guard = self.state.lock().await;
        // Read under the lock: a start that held it took the choice as it was.
        let node = self.with_app_overrides(config).propagation.node_dest();
        if let Some(state) = guard.as_ref() {
            state
                .commands_tx
                .try_send(CoreCommand::SetPropagationNode { node })
                .map_err(|e| match e {
                    mpsc::error::TrySendError::Full(_) => {
                        FfiError::Transport("command buffer full".to_string())
                    }
                    mpsc::error::TrySendError::Closed(_) => FfiError::NotRunning,
                })?;
        }
        Ok(())
    }

    /// MSGR-PROFILE: update the self status in the live announce `app_data`.
    /// Fire-and-forget, modeled on `set_background_delivery`: the command
    /// is intercepted in `node_loop`, rebuilds `announce_app_data`, and
    /// the next announce tick carries the new status to peers. Android is the source of
    /// truth (`ProfileStore`); push after node start + on editing.
    /// `NotRunning` = best-effort (the node will pick up the status on the next push).
    pub async fn set_profile_status(&self, status: String) -> Result<(), FfiError> {
        let guard = self.state.lock().await;
        if let Some(state) = guard.as_ref() {
            state
                .commands_tx
                .try_send(CoreCommand::SetProfileStatus { status })
                .map_err(|e| match e {
                    mpsc::error::TrySendError::Full(_) => {
                        FfiError::Transport("command buffer full".to_string())
                    }
                    mpsc::error::TrySendError::Closed(_) => FfiError::NotRunning,
                })?;
        }
        Ok(())
    }

    /// TASK-402: this node's full profile photo (JPEG or WebP, at most
    /// 16 KiB). Contacts of a pair are told its version with the profile
    /// and pull it themselves over the pair's Link. Push after node start
    /// and when the photo changes. An empty or oversized photo is refused.
    /// TASK-830: `large` is the photo opened full screen, cut from the same
    /// square (at most `MAX_LARGE_PHOTO_BYTES`); contacts pull it only when
    /// a person taps the avatar. `None` when there is none.
    pub async fn set_profile_photo(
        &self,
        photo: Vec<u8>,
        large: Option<Vec<u8>>,
    ) -> Result<(), FfiError> {
        if photo.is_empty() || photo.len() > min_node::MAX_PHOTO_BYTES {
            return Err(FfiError::InvalidArgument(format!(
                "photo of {} bytes, the ceiling is 1..={}",
                photo.len(),
                min_node::MAX_PHOTO_BYTES
            )));
        }
        if let Some(l) = large.as_ref() {
            if l.is_empty() || l.len() > min_node::MAX_LARGE_PHOTO_BYTES {
                return Err(FfiError::InvalidArgument(format!(
                    "large photo of {} bytes, the ceiling is 1..={}",
                    l.len(),
                    min_node::MAX_LARGE_PHOTO_BYTES
                )));
            }
        }
        self.dispatch_command(CoreCommand::SetProfilePhoto {
            photo: Some(photo),
            large,
        })
        .await
    }

    /// TASK-830: a person tapped the avatar of `peer_hash_hex`: pull its
    /// large photo over the pair's Link. It arrives as
    /// `NodeEventMore::ContactPhotoLarge`; with no answer nothing arrives
    /// and the app keeps showing the full photo.
    pub async fn request_contact_photo_large(&self, peer_hash_hex: String) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        self.dispatch_command(CoreCommand::WantContactPhotoLarge { peer_hash })
            .await
    }

    /// TASK-402: the person removed the full profile photo; contacts are
    /// told it is gone.
    pub async fn clear_profile_photo(&self) -> Result<(), FfiError> {
        self.dispatch_command(CoreCommand::SetProfilePhoto {
            photo: None,
            large: None,
        })
        .await
    }

    /// TASK-402: the app holds the photo of `peer_hash_hex` whose version
    /// is `hash` (the first 16 bytes of its SHA-256), so the node does not
    /// pull it again. Push after node start, per contact with a photo.
    pub async fn contact_photo_held(
        &self,
        peer_hash_hex: String,
        hash: Vec<u8>,
    ) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        let hash: [u8; min_node::PHOTO_HASH_LEN] = hash.try_into().map_err(|h: Vec<u8>| {
            FfiError::InvalidArgument(format!("photo hash of {} bytes", h.len()))
        })?;
        self.dispatch_command(CoreCommand::ContactPhotoHeld { peer_hash, hash })
            .await
    }

    /// `TRANSPORT-BATTERY-AWARE`: push a fresh `BatteryManager` +
    /// `ConnectivityManager` reading into the gentle-relay gate
    /// (`min_node::power::PowerState`). Fire-and-forget by the same pattern
    /// as [`Self::set_background_delivery`]: `node_loop` intercepts
    /// `SetPowerState` and mutates loop-local state directly.
    ///
    /// Android is the source of truth and re-pushes periodically — a silent
    /// channel is what makes the reading go stale (`config.power
    /// .stale_after_mins`, fail-closed while stale or before the first push).
    /// `NotRunning` = best-effort (the node fail-closes until the next push
    /// lands, which is correct for "we don't know").
    ///
    /// TASK-435: `metered` — `ConnectivityManager.isActiveNetworkMetered`
    /// (no network reads as metered); `prefs` — the user's relay conditions
    /// from the "Network" settings, pushed with every reading.
    ///
    /// TASK-666: `local_day` — the device's local date, days since
    /// 1970-01-01, the day the metered budget counts; `relayed_metered_today`
    /// — the count the device kept of that day from the last
    /// `RelayMeteredToday` event (`0` for a day it has none of). The node
    /// answers each push with `RelayMeteredToday`.
    pub async fn set_power_state(
        &self,
        charging: bool,
        battery_percent: u8,
        metered: bool,
        local_day: u32,
        relayed_metered_today: u64,
        prefs: RelayPrefs,
    ) -> Result<(), FfiError> {
        let guard = self.state.lock().await;
        if let Some(state) = guard.as_ref() {
            state
                .commands_tx
                .try_send(CoreCommand::SetPowerState {
                    reading: min_node::power::BatteryReading {
                        charging,
                        battery_percent,
                        metered,
                        local_day,
                        relayed_metered_today,
                    },
                    prefs: prefs.into(),
                })
                .map_err(|e| match e {
                    mpsc::error::TrySendError::Full(_) => {
                        FfiError::Transport("command buffer full".to_string())
                    }
                    mpsc::error::TrySendError::Closed(_) => FfiError::NotRunning,
                })?;
        }
        Ok(())
    }

    /// Kotlin: a BLE peer is connected, the GATT-MTU is negotiated. `peer_id` —
    /// exactly [`ADDRESS_LEN`] bytes of the identity hash (D2; Kotlin reads
    /// the Identity char or
    /// accepts 16B as the first packet — that is how the `ble-reticulum` connect flow is built).
    pub async fn ble_peer_connected(&self, peer_id: Vec<u8>, mtu: u16) -> Result<(), FfiError> {
        let peer = ble_peer_id(&peer_id)?;
        let mtu = ble_chunk_size(mtu)?;
        self.push_ble_inbound(BleInbound::PeerConnected { peer, mtu })
            .await
    }

    /// Kotlin: a BLE peer is disconnected (all its addresses; identity level D2).
    pub async fn ble_peer_disconnected(&self, peer_id: Vec<u8>) -> Result<(), FfiError> {
        let peer = ble_peer_id(&peer_id)?;
        self.push_ble_inbound(BleInbound::PeerDisconnected { peer })
            .await
    }

    /// Kotlin: a raw GATT chunk from the peer (after the identity handshake).
    /// Reassembly + parse — in the core (D1: Rust owns the fragmentation).
    pub async fn ingest_ble_chunk(&self, peer_id: Vec<u8>, chunk: Vec<u8>) -> Result<(), FfiError> {
        let from = ble_peer_id(&peer_id)?;
        self.push_ble_inbound(BleInbound::Chunk { from, chunk })
            .await
    }

    /// Long-poll for an outgoing BLE chunk (core → Kotlin radio). `None` —
    /// the node is stopped / not in BLE mode (the channel is closed).
    ///
    /// **Single-consumer contract** (like [`recv_event`]): holds the lock
    /// on `ble_outbound` across the await — one Kotlin loop. The lock is taken
    /// ONLY on `ble_outbound`, not on `state` (otherwise a hanging call
    /// would deadlock `stop()`).
    ///
    /// [`recv_event`]: NodeApi::recv_event
    pub async fn recv_ble_outbound(&self) -> Option<BleOutboundChunk> {
        let mut guard = self.ble_outbound.lock().await;
        let rx = guard.as_mut()?;
        rx.recv().await.map(|o| BleOutboundChunk {
            to: o.to.to_vec(),
            chunk: o.chunk,
        })
    }
}

/// TASK-435: the user's relay conditions (`min_node::power::RelayPrefs`),
/// held in Android prefs and pushed with every [`NodeApi::set_power_state`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct RelayPrefs {
    /// Off the charger, relay while the battery is above this percentage
    /// (TASK-811: the only battery limit).
    pub min_battery_percent: u8,
    /// TASK-666: bytes of other people's traffic the node may relay onto
    /// TCP peers over a metered network (mobile data) per local day; `0`
    /// relays none.
    pub metered_budget_bytes: u64,
}

impl From<RelayPrefs> for min_node::power::RelayPrefs {
    fn from(p: RelayPrefs) -> Self {
        Self {
            min_battery_percent: p.min_battery_percent,
            metered_budget_bytes: p.metered_budget_bytes,
        }
    }
}

/// TASK-302: a poisoned DEK mutex still locks.
#[cfg(test)]
mod lock_dek_tests {
    use super::*;

    #[test]
    fn lock_dek_wipes_the_key_behind_a_poisoned_mutex() {
        let api = crate::event_channel_closed_tests::bare_api();
        *api.dek.lock().unwrap() = DekState::Unlocked(Zeroizing::new([7; 32]));
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = api.dek.lock().unwrap();
            panic!("TASK-302: poison the DEK mutex");
        }));
        assert!(api.dek.is_poisoned(), "scene: the mutex is poisoned");

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(api.lock_dek()).unwrap();

        let state = api
            .dek
            .lock()
            .expect("the lock settled the state, so the mutex is clear");
        assert!(
            matches!(*state, DekState::Locked),
            "the key outlived lock_dek"
        );
    }

    /// TASK-503 (1): a full command queue must delay `DekLock`, not drop it.
    /// A dropped lock leaves the live store open behind the screen lock
    /// while the FFI side already reports the key locked.
    // The `ARM` line is the execution proof of the arm, not a debug trace.
    #[allow(clippy::print_stdout)]
    #[tokio::test]
    async fn lock_dek_is_not_lost_on_a_full_command_buffer() {
        let api = Arc::new(crate::event_channel_closed_tests::bare_api());
        *api.dek.lock().unwrap() = DekState::Unlocked(Zeroizing::new([7; 32]));
        let (commands_tx, mut commands_rx) = mpsc::channel::<CoreCommand>(COMMANDS_BUFFER);
        for i in 0..COMMANDS_BUFFER {
            commands_tx
                .try_send(CoreCommand::SyncPropagation)
                .unwrap_or_else(|e| panic!("prefill command {i} rejected: {e}"));
        }
        *api.state.lock().await = Some(RunState {
            cancel: CancellationToken::new(),
            join: tokio::spawn(std::future::pending::<Result<(), std::convert::Infallible>>()),
            commands_tx,
            local: None,
        });

        let locking = Arc::clone(&api);
        let lock = tokio::spawn(async move { locking.lock_dek().await });
        // The lock meets the queue full: the node loop is busy (a long inbound
        // `.await`) and drains nothing until the lock call has run.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        // Then the node drains its queue; the lock must turn up behind the backlog.
        let mut drained = 0usize;
        let mut lock_seen = false;
        while let Ok(Some(cmd)) =
            tokio::time::timeout(std::time::Duration::from_secs(2), commands_rx.recv()).await
        {
            if matches!(cmd, CoreCommand::DekLock) {
                lock_seen = true;
                break;
            }
            drained += 1;
        }
        let result = lock.await.expect("lock_dek task");
        println!(
            "ARM full-queue drained={drained} lock_seen={lock_seen} result_ok={}",
            result.is_ok()
        );
        assert_eq!(
            drained, COMMANDS_BUFFER,
            "the whole backlog was drained first"
        );
        assert!(lock_seen, "DekLock never reached the node loop");
        assert!(result.is_ok(), "lock_dek reported a failure: {result:?}");
        assert!(
            matches!(*api.dek.lock().unwrap(), DekState::Locked),
            "the FFI-side key must be locked"
        );
    }
}
