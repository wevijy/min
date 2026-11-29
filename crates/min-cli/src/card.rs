// SPDX-License-Identifier: Apache-2.0
//! TASK-458: the contact card of a desktop peer — shown to a phone, and a
//! phone's card taken in — so a PC can be a phone's contact.
//!
//! The card bytes and their check are the phone's own code
//! (`min_node::pq_bundle_session`, which `intro_card_export` and
//! `intro_card_import` in `min-ffi` call too); the link and the QR frames are
//! `min_node::intro_carrier`, held to Android's codec by a shared corpus.

use std::io::Write;
use std::time::Duration;

use anyhow::{Context, Result};
use min_identity::{Destination, PrivateIdentity};
use min_node::intro_carrier;
use min_node::pq_bundle_session::{self, IntroCardBound};
use min_node::propagation::peer::{DELIVERY_ASPECT, LXMF_APP_NAME};

/// The card this node hands out, as `intro_card_export` assembles it: the
/// LXMF delivery address, and part B signed with the store's current prekey
/// epoch (made here if the store has none yet; never rotated here, a running
/// node rotates its own).
///
/// TASK-595: every card carries a fresh secret of the first contact, held in
/// the store before the card leaves; a node reads it when it starts. Beside
/// a running node the store is the node's: `/card` in its chat hands the
/// secret to the node instead ([`mint_card`]).
pub(crate) fn own_card(
    me: &PrivateIdentity,
    store: &min_store::Store,
    label: &str,
    now_secs: u64,
) -> Result<Vec<u8>> {
    let (card, secret) = mint_card(me, store, label, now_secs)?;
    store
        .card_secret_add(&secret, min_store::now_ms())
        .context("card secret")?;
    Ok(card)
}

/// A card and the secret of the first contact it carries. The secret is
/// held by nobody yet: the caller hands it to the store or to the node.
pub(crate) fn mint_card(
    me: &PrivateIdentity,
    store: &min_store::Store,
    label: &str,
    now_secs: u64,
) -> Result<(Vec<u8>, min_crypto::rendezvous::RendezvousSecret)> {
    let dest = Destination::single_input(&me.public(), LXMF_APP_NAME, &[DELIVERY_ASPECT])?;
    let spk = pq_bundle_session::load_own_prekeys(store, now_secs)
        .context("own prekey slots")?
        .current();
    let secret = min_crypto::rendezvous::RendezvousSecret::new(rand::random());
    let card = pq_bundle_session::build_own_intro_card(me, &dest, &spk, label, &secret);
    Ok((card, secret))
}

/// Take a peer's card link in, as `intro_card_import` does: verified
/// against its own address, then written to `known_destinations`, where a
/// running node finds it. A card of `own`, this node's address, is refused.
pub(crate) fn add_card(
    store: &min_store::Store,
    link: &str,
    now_ms: i64,
    own: &[u8; min_identity::ADDRESS_LEN],
) -> Result<IntroCardBound> {
    let card = intro_carrier::parse_link(link)
        .context("not a card link: expected min://intro?c=… as the phone copies it")?;
    Ok(pq_bundle_session::bind_intro_card_of_another(
        &card, store, now_ms, own,
    )?)
}

/// The address a card of `me` names.
pub(crate) fn own_address(me: &PrivateIdentity) -> Result<[u8; min_identity::ADDRESS_LEN]> {
    Ok(Destination::single_input(&me.public(), LXMF_APP_NAME, &[DELIVERY_ASPECT])?.hash)
}

/// One QR frame for the terminal. Level L keeps a 420-byte frame at
/// version 14 (81 columns with the quiet zone): the logo the phone keeps
/// room for with level H is not drawn here. Light modules are drawn, as for
/// `node-link`, so it reads on a dark terminal.
fn draw(code: &qrcode::QrCode) -> String {
    use qrcode::render::unicode::Dense1x2;
    code.render::<Dense1x2>()
        .dark_color(Dense1x2::Light)
        .light_color(Dense1x2::Dark)
        .build()
}

/// All the frames of one card for the terminal, at one QR version: the
/// least that holds the longest frame. With the least version for each, the
/// short last frame came out smaller and the code jumped in size on the
/// screen (TASK-575); the phone holds one version for the loop too
/// (`qrLoopShape` in `ui/components/Qr.kt`).
pub(crate) fn render_frames(frames: &[String]) -> Result<Vec<String>> {
    let longest = frames
        .iter()
        .max_by_key(|f| f.len())
        .context("a card has at least one frame")?;
    let version = qrcode::QrCode::with_error_correction_level(longest, qrcode::EcLevel::L)
        .context("frame does not fit a QR code")?
        .version();
    frames
        .iter()
        .map(|f| {
            qrcode::QrCode::with_version(f, version, qrcode::EcLevel::L)
                .map(|code| draw(&code))
                .context("frame does not fit the loop's QR version")
        })
        .collect()
}

/// `card-show`: the link alone (`--link`) on stdout, or the frames in a loop
/// on stderr until Ctrl-C — the camera collects them in any order, as from
/// another phone's screen.
pub(crate) async fn show(
    me: &PrivateIdentity,
    store: &min_store::Store,
    label: &str,
    link_only: bool,
    frame: Duration,
) -> Result<()> {
    let now_secs = u64::try_from(min_store::now_ms() / 1000).unwrap_or(0);
    let card = own_card(me, store, label, now_secs)?;
    // TASK-595: the secret went to the store, which a node reads only when
    // it starts.
    eprintln!(
        "note: a `min run` already running does not hear this card until it restarts; \
         type /card in its chat instead"
    );
    if link_only {
        println!("{}", intro_carrier::link(&card));
        return Ok(());
    }
    let frames = render_frames(&intro_carrier::qr_fountain_frames(&card)?)?;
    let address = Destination::single_input(&me.public(), LXMF_APP_NAME, &[DELIVERY_ASPECT])?;
    let mut err = std::io::stderr();
    // Clear once; then each frame overwrites the last from the top.
    write!(err, "\x1b[2J")?;
    let stop = tokio::signal::ctrl_c();
    tokio::pin!(stop);
    for (i, qr) in frames.iter().enumerate().cycle() {
        write!(err, "\x1b[H")?;
        for line in qr.lines() {
            writeln!(err, "{line}\x1b[K")?;
        }
        write!(
            err,
            "\x1b[K{label} {}  frame {}/{}\n\x1b[KPhone: Add contact → Scan. Ctrl-C to stop.\x1b[J",
            address.hex_hash(),
            i + 1,
            frames.len(),
        )?;
        err.flush()?;
        tokio::select! {
            _ = tokio::time::sleep(frame) => {}
            _ = &mut stop => break,
        }
    }
    writeln!(err)?;
    Ok(())
}

#[cfg(test)]
mod tests;
