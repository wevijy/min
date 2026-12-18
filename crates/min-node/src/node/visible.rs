// SPDX-License-Identifier: Apache-2.0
//! TASK-657: «Быть видимым» — a window in which the direct neighbours of a
//! person see that someone next to them can be met, by a short code and
//! nothing else (decisions 2026-12-16, variant A of researcher BD).
//!
//! The node draws a temporary identity for the window (X25519, Ed25519 and
//! ML-DSA-65; [`PrivateIdentity::generate`]), kept only in memory. Its
//! address is the hash of its key ([`rendezvous_addr_of_key`]), as a
//! rendezvous address, so it is tied neither to the permanent address nor
//! to any pair, nor to the window before. The screen shows a code of
//! [`CODE_LEN`] characters drawn from the key ([`visible_code`]).
//!
//! On the air: one beacon ([`KIND_BEACON`]) to each direct Wi-Fi and
//! Bluetooth neighbour when the window opens and to each neighbour that
//! connects during it — the temporary key and the minutes left, no name,
//! no permanent address. It rides the nearby context
//! ([`min_packet::CONTEXT_NEARBY`]), which a relay does not pass on
//! ([`crate::relay::ends_here`]). ML-KEM does not go into the beacon: a
//! Link to the temporary address gets a fresh one in its upgrade.
//!
//! While the window is open the temporary address answers a path request
//! from a direct neighbour and a Link request. When it ends — its time is
//! over or the person turned it off — the identity is dropped and the
//! address answers nothing: no path, no Link, no single packet.
//!
//! Step 1 (this module): the window, the beacon, the doors. The request a
//! neighbour sends over the Link («Хотят добавиться», TASK-581) and the
//! six-digit check at «Принять» are the next step; until then the upgrade
//! of a Link to the temporary address is refused, so the node's own
//! identity never signs on it.

use super::*;
use min_crypto::rendezvous::rendezvous_addr_of_key;
use min_identity::CORE_PUBLIC_LEN;
use std::collections::VecDeque;
use tokio::time::Instant;

/// How long a window lasts unless the person picks otherwise.
pub const VISIBLE_DEFAULT: Duration = Duration::from_secs(10 * 60);
/// The longest window: there is no «forever».
pub const VISIBLE_MAX: Duration = Duration::from_secs(60 * 60);

/// The beacon: `kind || temporary key || minutes left`.
pub(crate) const KIND_BEACON: u8 = 0x03;
/// Length of a beacon.
pub(crate) const BEACON_LEN: usize = 1 + CORE_PUBLIC_LEN + 1;

/// Characters of the code the screen shows.
pub const CODE_LEN: usize = 6;
/// What the code is drawn under, so it is no other hash of the key.
const CODE_LABEL: &[u8] = b"min/visible/code/v1";
/// Crockford's base32: no I, L, O or U to misread.
const CODE_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Beacons sent a minute, all neighbours together: a peer that comes and
/// goes cannot make the node talk without end.
const BEACONS_PER_MINUTE: usize = 32;
/// The window that budget counts in.
const BEACON_BUDGET_WINDOW: Duration = Duration::from_secs(60);

/// The code of the temporary key `key`: [`CODE_LEN`] base32 characters,
/// 30 bits. Whoever wants another key with the same code has to draw about
/// 2^30 keys; the person checks the code against the visible screen.
pub fn visible_code(key: &[u8; CORE_PUBLIC_LEN]) -> String {
    let digest = min_identity::full_hash_concat(CODE_LABEL, key);
    let mut bits: u64 = 0;
    for byte in &digest[..4] {
        bits = (bits << 8) | u64::from(*byte);
    }
    (0..CODE_LEN)
        .map(|i| {
            let shift = 32 - 5 * (i as u32 + 1);
            char::from(CODE_ALPHABET[((bits >> shift) & 0x1F) as usize])
        })
        .collect()
}

/// An open window.
pub(crate) struct Window {
    /// The temporary identity; dropped with the window.
    pub(crate) identity: PrivateIdentity,
    /// Its address.
    pub(crate) addr: [u8; ADDRESS_LEN],
    /// Its code.
    pub(crate) code: String,
    /// When it ends.
    until: Instant,
}

/// This node's window, if one is open.
#[derive(Default)]
pub(crate) struct Visible {
    window: Option<Window>,
    sent: VecDeque<Instant>,
}

impl Visible {
    /// The window, while it is open at `now`.
    pub(crate) fn open(&self, now: Instant) -> Option<&Window> {
        self.window.as_ref().filter(|w| now < w.until)
    }

    /// The identity `addr` answers with: the temporary one, while its
    /// window is open.
    pub(crate) fn answers(
        &self,
        addr: &[u8; ADDRESS_LEN],
        now: Instant,
    ) -> Option<&PrivateIdentity> {
        self.open(now)
            .filter(|w| w.addr == *addr)
            .map(|w| &w.identity)
    }

    /// Drop a window whose time is over at `now`, its identity with it.
    /// Whether one was dropped.
    fn close_if_over(&mut self, now: Instant) -> bool {
        if self.window.as_ref().is_some_and(|w| now >= w.until) {
            self.window = None;
            return true;
        }
        false
    }

    /// Whether a beacon fits the budget now; counts it when it does.
    fn spend(&mut self, now: Instant) -> bool {
        while self
            .sent
            .front()
            .is_some_and(|at| now.duration_since(*at) >= BEACON_BUDGET_WINDOW)
        {
            self.sent.pop_front();
        }
        if self.sent.len() >= BEACONS_PER_MINUTE {
            return false;
        }
        self.sent.push_back(now);
        true
    }
}

/// The beacon of `window` at `now`.
fn beacon(window: &Window, now: Instant) -> Vec<u8> {
    let left = window
        .until
        .saturating_duration_since(now)
        .as_secs()
        .div_ceil(60);
    let mut out = Vec::with_capacity(BEACON_LEN);
    out.push(KIND_BEACON);
    out.extend_from_slice(&window.identity.public_bytes());
    out.push(u8::try_from(left).unwrap_or(u8::MAX));
    out
}

/// Send the open window's beacon to `addr`, within the budget.
async fn send_beacon<T: Transport>(addr: TransportAddr, transport: &T, state: &mut NodeLoopState) {
    let now = Instant::now();
    let Some(payload) = state.visible.open(now).map(|w| beacon(w, now)) else {
        return;
    };
    if !state.visible.spend(now) {
        tracing::debug!(?addr, "TASK-657: beacon budget spent");
        return;
    }
    super::nearby::send(addr, payload, transport).await;
}

/// The window as the app shows it.
fn opened_event(window: &Window, clock: Clock, now: Instant) -> NodeEvent {
    let left = window.until.saturating_duration_since(now);
    NodeEvent::VisibleWindow {
        dest: window.addr,
        code: window.code.clone(),
        until_unix_ms: clock.unix_ms() + left.as_millis() as u64,
    }
}

/// Open a window of `minutes` (`0` for [`VISIBLE_DEFAULT`], at most
/// [`VISIBLE_MAX`]); an open window is replaced by a new one, with a new
/// identity. Its beacon goes to every direct neighbour now.
pub(super) async fn start<T: Transport>(
    minutes: u32,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let span = match minutes {
        0 => VISIBLE_DEFAULT,
        m => Duration::from_secs(u64::from(m) * 60),
    }
    .min(VISIBLE_MAX);
    let identity = PrivateIdentity::generate();
    let key = identity.public_bytes();
    let now = Instant::now();
    let window = Window {
        addr: rendezvous_addr_of_key(&key),
        code: visible_code(&key),
        identity,
        until: now + span,
    };
    emit(events_tx, opened_event(&window, clock, now));
    tracing::info!(
        minutes = span.as_secs() / 60,
        "TASK-657: visible window opened"
    );
    state.visible.window = Some(window);
    for addr in state.nearby.neighbours() {
        send_beacon(addr, transport, state).await;
    }
}

/// Close the window now: the identity goes, the address falls silent.
pub(super) fn stop(events_tx: &Option<EventSink>, state: &mut NodeLoopState) {
    if state.visible.window.take().is_some() {
        tracing::info!("TASK-657: visible window closed");
        emit(events_tx, NodeEvent::VisibleWindowEnded);
    }
}

/// On a tick: a window whose time is over is closed.
pub(super) fn tick(events_tx: &Option<EventSink>, state: &mut NodeLoopState) {
    if state.visible.close_if_over(Instant::now()) {
        tracing::info!("TASK-657: visible window over");
        emit(events_tx, NodeEvent::VisibleWindowEnded);
    }
}

/// A direct neighbour connected: it gets the beacon of an open window.
pub(super) async fn on_connected<T: Transport>(
    addr: TransportAddr,
    transport: &T,
    state: &mut NodeLoopState,
) {
    if super::nearby::takes(&addr) {
        send_beacon(addr, transport, state).await;
    }
}

/// A beacon from the direct neighbour at `from`.
pub(super) fn on_beacon(from: TransportAddr, payload: &[u8], events_tx: &Option<EventSink>) {
    if payload.len() != BEACON_LEN {
        return;
    }
    let key: [u8; CORE_PUBLIC_LEN] = payload[1..1 + CORE_PUBLIC_LEN]
        .try_into()
        .expect("length checked");
    let minutes = payload[BEACON_LEN - 1];
    let max_minutes = VISIBLE_MAX.as_secs() / 60;
    if minutes == 0 || u64::from(minutes) > max_minutes {
        tracing::debug!(
            ?from,
            minutes,
            "TASK-657: beacon with a window out of range dropped"
        );
        return;
    }
    tracing::info!(?from, "TASK-657: someone next to this node is visible");
    emit(
        events_tx,
        NodeEvent::VisibleNearby {
            addr: from,
            dest: rendezvous_addr_of_key(&key),
            code: visible_code(&key),
            minutes_left: minutes,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_is_six_characters_of_the_alphabet_and_follows_the_key() {
        let a = PrivateIdentity::generate().public_bytes();
        let b = PrivateIdentity::generate().public_bytes();
        let code = visible_code(&a);
        assert_eq!(code.len(), CODE_LEN);
        assert!(code.bytes().all(|c| CODE_ALPHABET.contains(&c)), "{code}");
        assert_eq!(code, visible_code(&a));
        assert_ne!(code, visible_code(&b), "two fresh keys, one code");
    }

    /// TASK-657: when the window is over, the temporary identity is gone
    /// from the node: nothing answers on its address, and the window holds
    /// no key any more.
    #[test]
    fn the_temporary_keys_are_gone_after_the_window() {
        let identity = PrivateIdentity::generate();
        let key = identity.public_bytes();
        let addr = rendezvous_addr_of_key(&key);
        let start = Instant::now();
        let mut visible = Visible {
            window: Some(Window {
                identity,
                addr,
                code: visible_code(&key),
                until: start + VISIBLE_DEFAULT,
            }),
            sent: VecDeque::new(),
        };
        assert!(visible.answers(&addr, start).is_some());
        assert!(!visible.close_if_over(start + VISIBLE_DEFAULT - Duration::from_secs(1)));
        let over = start + VISIBLE_DEFAULT;
        assert!(
            visible.answers(&addr, over).is_none(),
            "the address answers past its window"
        );
        assert!(visible.close_if_over(over));
        assert!(
            visible.window.is_none(),
            "the temporary identity outlived its window"
        );
    }

    #[test]
    fn a_beacon_fits_one_ble_fragment_with_its_header() {
        // 27 bytes of a HEADER_1 data packet plus the beacon.
        const { assert!(27 + BEACON_LEN <= 180) };
        assert_eq!(BEACON_LEN, 66);
    }
}
