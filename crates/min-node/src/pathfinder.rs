// SPDX-License-Identifier: Apache-2.0
//! Path-request resolver: отправить path-request, дождаться path-response (announce
//! от relay), вернуть `PublicIdentity` адресата.
//!
//! Используется одноразовыми CLI-командами (`min send`), не event-loop'ом.
//! Поэтому работает поверх [`TcpAnnounceClient`], а не [`Transport`].
//!
//! [`Transport`]: min_transport::Transport
//! [`TcpAnnounceClient`]: min_transport::TcpAnnounceClient

use min_identity::ADDRESS_LEN;
use min_packet::TAG_LEN;
use std::time::Duration;

use anyhow::{Context, Result};
use min_identity::PublicIdentity;
use min_transport::{IncomingPacket, TcpAnnounceClient};
use rand::{Rng, RngCore};
use tracing::{info, warn};

/// Reference: `RNS/Transport.py: PATHFINDER_R = 1` (числу retries; всего попыток = R+1).
pub(crate) const PATHFINDER_R: u32 = 1;
/// `PATHFINDER_G = 5` сек — grace между попытками.
pub(crate) const PATHFINDER_G: Duration = Duration::from_secs(5);
/// `PATHFINDER_RW = 0.5` сек — random jitter, чтобы избежать sync flood'а.
pub(crate) const PATHFINDER_RW_MS: u64 = 500;

/// Случайный tag для path-request ([`TAG_LEN`] байт). Не адрес и не хеш —
/// nonce, поэтому при расширении адреса остаётся 16-байтовым
/// (`Identity.get_random_hash()`).
pub(crate) fn random_tag() -> [u8; TAG_LEN] {
    let mut out = [0u8; TAG_LEN];
    rand::thread_rng().fill_bytes(&mut out);
    out
}

/// Resolve через path-request с retries (3e Task #34, G4).
///
/// До `PATHFINDER_R + 1 = 2` попыток. Между ними sleep `PATHFINDER_G + jitter(0..RW)`.
/// Per-attempt timeout = `per_attempt`. Возвращает `PublicIdentity` первой удачной
/// попытки или ошибку, если все попытки превышены.
pub async fn resolve_via_path_request_with_retries(
    client: &mut TcpAnnounceClient,
    target_hash: [u8; ADDRESS_LEN],
    per_attempt: Duration,
) -> Result<PublicIdentity> {
    let mut last_err: Option<anyhow::Error> = None;
    for attempt in 0..=PATHFINDER_R {
        match resolve_via_path_request(client, target_hash, per_attempt).await {
            Ok(id) => {
                if attempt > 0 {
                    info!(attempt, "path-request succeeded after retry");
                }
                return Ok(id);
            }
            Err(e) => {
                if attempt < PATHFINDER_R {
                    let jitter_ms = rand::thread_rng().gen_range(0..=PATHFINDER_RW_MS);
                    let grace = PATHFINDER_G + Duration::from_millis(jitter_ms);
                    warn!(
                        attempt,
                        next_retry_in_ms = grace.as_millis() as u64,
                        error = %e,
                        "path-request attempt failed, retrying"
                    );
                    tokio::time::sleep(grace).await;
                } else {
                    warn!(attempt, error = %e, "path-request final attempt failed");
                }
                last_err = Some(e);
            }
        }
    }
    Err(last_err
        .unwrap_or_else(|| anyhow::anyhow!("path-request: no attempts ran (programming error)")))
}

/// Отправить path-request на `target_hash` и дождаться announce от relay
/// с матчем `destination_hash == target_hash`. Принимает оба context'а
/// (NONE / PATH_RESPONSE) и оба header (HEADER_1 / HEADER_2) — `verify()` + dest-match
/// является основным gate'ом.
pub(crate) async fn resolve_via_path_request(
    client: &mut TcpAnnounceClient,
    target_hash: [u8; ADDRESS_LEN],
    timeout: Duration,
) -> Result<PublicIdentity> {
    let tag = random_tag();
    let pr = min_packet::PathRequest::new(target_hash, tag);
    info!(
        target = %hex::encode(target_hash),
        tag = %hex::encode(tag),
        timeout_s = timeout.as_secs(),
        "sending path-request",
    );
    client
        .send_path_request(&pr)
        .await
        .context("send path-request")?;

    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            anyhow::bail!(
                "path-request timeout {}s — relay не вернул announce для {}",
                timeout.as_secs(),
                hex::encode(target_hash),
            );
        }
        let remaining = deadline - now;
        match client.recv_packet(remaining).await? {
            Some(IncomingPacket::Announce(announce)) => {
                if announce.destination_hash != target_hash {
                    tracing::debug!(
                        got = %hex::encode(announce.destination_hash),
                        want = %hex::encode(target_hash),
                        "announce от другого destination, пропускаем",
                    );
                    continue;
                }
                // ANNOUNCE-A5: одноразовая CLI-команда работает поверх голого
                // TCP-клиента — ни `PathTable`, ни store'а под рукой нет,
                // значит и ML-DSA-ключа адресата тоже (`None`). Проверяется
                // только подпись, адрес остаётся непроверенным: мы получаем
                // core-ключи для классического пути (`min_crypto::encrypt` у
                // вызывающего), а не доказательство личности. Secure-путь этой
                // веткой не пользуется — он идёт через `node_loop`, где бандл
                // подтягивается лениво (A4).
                let verified = announce
                    .verify(None)
                    .map_err(|e| anyhow::anyhow!("path-response announce.verify: {e}"))?;
                info!(
                    is_path_response = announce.is_path_response,
                    hops = announce.hops,
                    "path-response received",
                );
                return Ok(verified);
            }
            Some(other) => {
                tracing::debug!(?other, "пакет не announce, пропускаем");
            }
            None => {
                anyhow::bail!(
                    "path-request timeout {}s (recv_packet returned None)",
                    timeout.as_secs()
                );
            }
        }
    }
}
