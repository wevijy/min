// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import org.min.android.identity.AddressWidth
import uniffi.min_ffi.BleEphemeralSignature

/**
 * SEC-BLE: a pure-Kotlin state machine for Ed25519 challenge/response
 * authentication over GATT. Extracted from [BleRadioManager] for a unit test
 * without a BLE stack (Robolectric is not needed).
 *
 * **Symmetric since 2026-09-01 (`SEC-BLE-SYMMETRIC-AUTH`).** Before the fix the central
 * challenged the peripheral, and the peripheral answered and immediately moved to `Authed`,
 * checking nothing about its counterpart: the `peerId` it claimed was accepted without a
 * proof, and the caller filled the routing map on that basis
 * (`BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION-GATE-IS-FREE` — measured:
 * an attacker who claimed someone else's id reached `Authed` in 5 of 5 attempts and
 * evicted the record of the real peer). Now a counter-check is built into
 * the same exchange: answering the central's challenge, the peripheral embeds
 * ITS OWN nonce in the tail of the NOTIFY; the central must sign it and return the proof
 * in a SECOND WRITE before the peripheral sets `Authed`.
 *
 * Role contract:
 *
 * Central (init pair via scan→connect→READ Identity-char):
 *   1) READ of the Identity char → [ID_LEN]B connection label (one-off, not an
 *      identity — `BLE-IDENTITY-CHAR-WORLD-READABLE`); the FSM does not parse it
 *   2) [centralOnIdentityClaimed] → 32B nonce, which must be WRITTEN to AUTH_CHALLENGE
 *   3) Subscribe to AUTH_RESPONSE NOTIFY (BEFORE the WRITE — otherwise a race)
 *   4) NOTIFY response, [COMBINED_RESPONSE_LEN]B = `sig||ed_pub||x25519_pub||peer_nonce`
 *      → [centralOnResponse] checks exactly one question about the peripheral:
 *      does it own the key pair lying in this same response (Ed25519 verify
 *      over the bound payload) → `Ok`/`Reject`.
 *   5) On `Ok` — [buildPeerProof] over the trailing `peer_nonce` (the last
 *      [NONCE_LEN] bytes of the payload), WRITE [RESPONSE_LEN]B to AUTH_PEER_RESPONSE:
 *      it is our turn to prove the same about ourselves to the peripheral.
 *
 * Peripheral (accept connect via GATT-server):
 *   1) The first [ID_LEN]B WRITE to the RX char (legacy handshake) → [peripheralOnIdWrite]
 *   2) WRITE to the AUTH_CHALLENGE char (32B nonce) → [peripheralOnChallenge]
 *      → inside: [ephemeralSign] (one-off pair + signature in one FFI call)
 *      + a fresh counter nonce → NOTIFY response =
 *      sig||ed||x25519||peer_nonce ([COMBINED_RESPONSE_LEN]B)
 *      → state = `AwaitingPeerProof` (**not** `Authed`: the central has proved nothing yet;
 *      our answer proves only OUR identity, and that is legitimate
 *      for anyone — the same argument as for the READ of the Identity char).
 *   3) WRITE to the AUTH_PEER_RESPONSE char ([RESPONSE_LEN]B = `sig||ed||x25519`)
 *      → [peripheralOnPeerProof] checks THE SAME question about the central (verification
 *      of the counter-signature) → on success state = `Authed`; until then EVERYTHING from the
 *      peer is dropped, and the caller must not register the peer in the routing map.
 *
 * Any data chunk before `Authed` — drop (state-machine gate); the caller
 * MUST NOT push into `nodeApi.ingestBleChunk` until [centralIsAuthed]/
 * [peripheralIsAuthed] == false.
 *
 * **`BLE-IDENTITY-CHAR-WORLD-READABLE`: there is no longer any binding of the claimed address to
 * keys here.** Both roles sign with a ONE-OFF pair
 * ([ephemeralSign]), which by construction is not and cannot be in the store —
 * the former `bindingCallback` ("does the pair belong to the declared address")
 * would answer `UNKNOWN_PEER` on EVERY connection, that is, it would check one and the
 * same useless "no". `AuthResult.Ok.addressVerified` is now always
 * `false` — only a temporary pair is proven, not the recognisability of a permanent
 * counterpart; recognition is a task for the layer above (card/bundle),
 * not for the BLE transport.
 *
 * **The key of both state maps is the transport address of the connection.** The claimed
 * identity-hash cannot be the key: the counterpart names it itself
 * (`BLE-CENTRAL-FSM-KEYED-BY-CLAIMED-ID`), and a neighbour who claimed someone else's id
 * would disrupt the state of an already verified peer.
 */
class BleChallengeStateMachine(
    /**
     * `BLE-IDENTITY-CHAR-WORLD-READABLE` shoulder (b): (nonce) → one-off
     * (ed_pub, x25519_pub, sig) over this nonce. Throws on an FFI error. Common
     * to both roles: the central signs the peripheral's counter-nonce in the same way
     * as the peripheral signs the central's nonce — the side does not
     * influence WHAT is signed. In one call, not sign+pubkeys
     * separately: the key pair is born and dies inside the FFI call; separate
     * calls would give a desync (a signature by one pair, pubkeys by another).
     */
    private val ephemeralSign: (nonce: ByteArray) -> BleEphemeralSignature,
    /** verify callback: (peer_ed, peer_x, nonce, sig) → true/false. */
    private val verifyCallback: (
        peerEd: ByteArray,
        peerX: ByteArray,
        nonce: ByteArray,
        sig: ByteArray,
    ) -> Boolean,
    /** RNG for the nonce. A test may replace it with a deterministic one. */
    private val rng: () -> ByteArray = { defaultNonce() },
) {
    /**
     * Central state — key is **the transport address**, not the claimed id.
     *
     * `BLE-CENTRAL-FSM-KEYED-BY-CLAIMED-ID`: the key was the hex that
     * the counterpart itself had sent, so a neighbour who claimed someone else's id
     * overwrote the `Authed`
     * of an already verified peer, and its chunks began to be silently dropped. The address
     * of the connection comes from the stack; it cannot be forged within one link;
     * the claimed identity lives as a **field** of the state and is checked by a
     * binding.
     */
    private val centralStates = ConcurrentHashMap<String, CentralState>()

    // --- peripheral state (by device address) ---
    private val peripheralStates = ConcurrentHashMap<String, PeripheralState>()

    // TASK-306 B N-5: every transition after the entry is a compare-and-set
    // against the state it read (`replace(key, old, new)`): a `forget*` from
    // the disconnect callback that lands mid-transition stays forgotten,
    // instead of being overwritten by a late `Authed`.

    /**
     * Central: we got the peer's identity-hash from the READ of the Identity char on
     * the connection [deviceAddr]. Returns a 32B nonce, which the caller needs to
     * WRITE to AUTH_CHALLENGE. State: → `CentralAwaitingResponse`.
     */
    fun centralOnIdentityClaimed(deviceAddr: String, peerIdHashHex: String): ByteArray {
        val nonce = rng()
        require(nonce.size == NONCE_LEN) { "nonce must be $NONCE_LEN bytes" }
        centralStates[deviceAddr] = CentralState.AwaitingResponse(peerIdHashHex, nonce)
        return nonce
    }

    /**
     * Central: we got an AUTH_RESPONSE NOTIFY on the connection [deviceAddr].
     * Layout: sig(64) || ed_pub(32) || x25519_pub(32) || peer_nonce(32) =
     * [COMBINED_RESPONSE_LEN] bytes — the last [NONCE_LEN] bytes; the caller
     * must, after `Ok`, sign them via [buildPeerProof] and WRITE the result to
     * AUTH_PEER_RESPONSE (`SEC-BLE-SYMMETRIC-AUTH`, the counter arm).
     * Returns [AuthResult]:
     * - [AuthResult.Ok] — the signature of the one-off pair is valid (`addressVerified`
     *   is always `false`, see [BleChallengeStateMachine] — there is nothing to check
     *   the address against).
     * - [AuthResult.Reject] — bad length / verify fail → drop peer.
     */
    fun centralOnResponse(deviceAddr: String, response: ByteArray): AuthResult {
        val state = centralStates[deviceAddr]
        if (state !is CentralState.AwaitingResponse) {
            return AuthResult.Reject("unexpected response in state=$state")
        }
        val peerIdHashHex = state.claimedIdHex
        if (response.size != COMBINED_RESPONSE_LEN) {
            centralStates.replace(deviceAddr, state, CentralState.Failed)
            return AuthResult.Reject(
                "response len=${response.size}, expected $COMBINED_RESPONSE_LEN",
            )
        }
        val sig = response.copyOfRange(0, 64)
        val edPub = response.copyOfRange(64, 96)
        val xPub = response.copyOfRange(96, 128)

        // 1) Verify Ed25519 over the bound payload (inside the FFI).
        val sigOk = try {
            verifyCallback(edPub, xPub, state.nonce, sig)
        } catch (t: Throwable) {
            centralStates.replace(deviceAddr, state, CentralState.Failed)
            return AuthResult.Reject("verify threw: ${t.message}")
        }
        if (!sigOk) {
            centralStates.replace(deviceAddr, state, CentralState.Failed)
            return AuthResult.Reject("Ed25519 verify failed")
        }
        // `BLE-IDENTITY-CHAR-WORLD-READABLE`: the pair is one-off; there is no binding to
        // the declared address any more and there cannot be (nothing to check against
        // by construction). `addressVerified = false` always — recognition of the
        // permanent counterpart is decided by the layer above, not the BLE transport.
        if (!centralStates.replace(deviceAddr, state, CentralState.Authed(peerIdHashHex))) {
            return AuthResult.Reject("connection forgotten during verify")
        }
        return AuthResult.Ok(addressVerified = false)
    }

    /**
     * Central: sign the `peer_nonce` that the peripheral embedded in the tail of the
     * combined AUTH_RESPONSE, and assemble [RESPONSE_LEN]B `sig||ed||x25519` —
     * the same format in which the peripheral proves ITSELF in [peripheralOnChallenge].
     * The caller WRITEs the result to AUTH_PEER_RESPONSE. Throws on an
     * FFI error (the decision about a disconnect belongs to the caller, as everywhere on the
     * central side: here the FSM keeps no state for this step, so signing the counter nonce
     * can be done without it).
     */
    fun buildPeerProof(peerNonce: ByteArray): ByteArray {
        val es = ephemeralSign(peerNonce)
        val proof = ByteArray(RESPONSE_LEN)
        System.arraycopy(es.sig, 0, proof, 0, SIG_LEN)
        System.arraycopy(es.edPub, 0, proof, SIG_LEN, PUB_LEN)
        System.arraycopy(es.x25519Pub, 0, proof, SIG_LEN + PUB_LEN, PUB_LEN)
        return proof
    }

    /**
     * Peripheral: the first [ID_LEN]B WRITE to RX — the peer declared its identity-hash.
     * State: → `PeripheralAwaitingChallenge`. Until the challenge ALL further
     * WRITEs are dropped (see [peripheralOnDataChunk]).
     */
    fun peripheralOnIdWrite(deviceAddr: String, peerId: ByteArray) {
        if (peerId.size != ID_LEN) return
        // TASK-306 edge-6: the handshake starts once per connection; a second
        // id write does not restart it ([forgetPeripheral] ends it).
        peripheralStates.putIfAbsent(deviceAddr, PeripheralState.AwaitingChallenge(peerId))
    }

    /**
     * Peripheral: WRITE to AUTH_CHALLENGE — a 32B nonce. We sign it, assembling
     * combined response (sig||ed||x25519||peer_nonce, [COMBINED_RESPONSE_LEN]B) —
     * the last [NONCE_LEN] bytes — our COUNTER nonce for the central. State →
     * `AwaitingPeerProof`, **not** `Authed`: this response proves only OUR
     * identity; the central has not proved anything yet (`SEC-BLE-SYMMETRIC-AUTH`).
     * Returns [ChallengeOutcome]:
     * - [ChallengeOutcome.Respond] — the payload is ready for NOTIFY to AUTH_RESPONSE.
     * - [ChallengeOutcome.Reject] — preconditions violated (drop the connection).
     */
    fun peripheralOnChallenge(deviceAddr: String, nonce: ByteArray): ChallengeOutcome {
        val state = peripheralStates[deviceAddr]
        if (state !is PeripheralState.AwaitingChallenge) {
            return ChallengeOutcome.Reject("challenge in state=$state")
        }
        if (nonce.size != NONCE_LEN) {
            peripheralStates.replace(deviceAddr, state, PeripheralState.Failed)
            return ChallengeOutcome.Reject("nonce len=${nonce.size}, expected $NONCE_LEN")
        }
        val es = try {
            ephemeralSign(nonce)
        } catch (t: Throwable) {
            peripheralStates.replace(deviceAddr, state, PeripheralState.Failed)
            return ChallengeOutcome.Reject("sign threw: ${t.message}")
        }
        val (sig, edPub, xPub) = Triple(es.sig, es.edPub, es.x25519Pub)
        if (sig.size != SIG_LEN) {
            peripheralStates.replace(deviceAddr, state, PeripheralState.Failed)
            return ChallengeOutcome.Reject("sig len=${sig.size}, expected $SIG_LEN")
        }
        if (edPub.size != PUB_LEN || xPub.size != PUB_LEN) {
            peripheralStates.replace(deviceAddr, state, PeripheralState.Failed)
            return ChallengeOutcome.Reject("own pub keys bad len")
        }
        val peerNonce = rng()
        require(peerNonce.size == NONCE_LEN) { "peer nonce must be $NONCE_LEN bytes" }
        val response = ByteArray(COMBINED_RESPONSE_LEN)
        System.arraycopy(sig, 0, response, 0, SIG_LEN)
        System.arraycopy(edPub, 0, response, SIG_LEN, PUB_LEN)
        System.arraycopy(xPub, 0, response, SIG_LEN + PUB_LEN, PUB_LEN)
        System.arraycopy(peerNonce, 0, response, RESPONSE_LEN, NONCE_LEN)
        val next = PeripheralState.AwaitingPeerProof(state.peerId, peerNonce)
        if (!peripheralStates.replace(deviceAddr, state, next)) {
            return ChallengeOutcome.Reject("connection forgotten during sign")
        }
        return ChallengeOutcome.Respond(response)
    }

    /**
     * Peripheral: WRITE to AUTH_PEER_RESPONSE — the central proves ownership of
     * the `peerId` it introduced itself with in the first write to RX
     * ([peripheralOnIdWrite]). The symmetric half of `SEC-BLE-SYMMETRIC-AUTH`:
     * until this step the central passed on empty ground, and the same hole let
     * ANY claimed address into `Authed`
     * (`BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION-GATE-IS-FREE` — measured
     * 5 of 5). Only now may `Authed` be set, and only now may the
     * caller register the peer in the routing map.
     * Returns [AuthResult] — the same semantics as [centralOnResponse]:
     * [AuthResult.Ok.addressVerified] is always `false`; there is nothing to check
     * the address against.
     */
    fun peripheralOnPeerProof(deviceAddr: String, proof: ByteArray): AuthResult {
        val state = peripheralStates[deviceAddr]
        if (state !is PeripheralState.AwaitingPeerProof) {
            return AuthResult.Reject("peer proof in state=$state")
        }
        if (proof.size != RESPONSE_LEN) {
            peripheralStates.replace(deviceAddr, state, PeripheralState.Failed)
            return AuthResult.Reject("peer proof len=${proof.size}, expected $RESPONSE_LEN")
        }
        val sig = proof.copyOfRange(0, SIG_LEN)
        val edPub = proof.copyOfRange(SIG_LEN, SIG_LEN + PUB_LEN)
        val xPub = proof.copyOfRange(SIG_LEN + PUB_LEN, RESPONSE_LEN)

        val sigOk = try {
            verifyCallback(edPub, xPub, state.peerNonce, sig)
        } catch (t: Throwable) {
            peripheralStates.replace(deviceAddr, state, PeripheralState.Failed)
            return AuthResult.Reject("verify threw: ${t.message}")
        }
        if (!sigOk) {
            peripheralStates.replace(deviceAddr, state, PeripheralState.Failed)
            return AuthResult.Reject("Ed25519 verify failed")
        }
        // `BLE-IDENTITY-CHAR-WORLD-READABLE`: see centralOnResponse — the pair is
        // one-off; there is no longer a binding to the claimed id.
        if (!peripheralStates.replace(deviceAddr, state, PeripheralState.Authed(state.peerId))) {
            return AuthResult.Reject("connection forgotten during verify")
        }
        return AuthResult.Ok(addressVerified = false)
    }

    /**
     * Peripheral: a data chunk arrived on RX (not the first [ID_LEN]B). The caller
     * forwards it to `nodeApi.ingestBleChunk` ONLY if [PeripheralIngestDecision.Forward]
     * is returned; otherwise — drop.
     */
    fun peripheralOnDataChunk(deviceAddr: String): PeripheralIngestDecision =
        when (val s = peripheralStates[deviceAddr]) {
            is PeripheralState.Authed -> PeripheralIngestDecision.Forward(s.peerId)
            else -> PeripheralIngestDecision.Drop
        }

    /** Central: a data chunk arrived via TX NOTIFY on the connection [deviceAddr]. */
    fun centralIsAuthed(deviceAddr: String): Boolean =
        centralStates[deviceAddr] is CentralState.Authed

    /**
     * The identity proven on the connection [deviceAddr], or `null` if the
     * handshake has not yet passed. We return the hex FROM the state, not from the map
     * "identity → gatt": the reverse lookup by the claimed id was the surface
     * `BLE-CENTRAL-FSM-KEYED-BY-CLAIMED-ID`.
     */
    fun centralAuthedPeer(deviceAddr: String): String? =
        (centralStates[deviceAddr] as? CentralState.Authed)?.peerIdHashHex

    /** Release the state on the connection's disconnect. */
    fun forgetCentral(deviceAddr: String) {
        centralStates.remove(deviceAddr)
    }

    fun forgetPeripheral(deviceAddr: String) {
        peripheralStates.remove(deviceAddr)
    }

    /** Find out whether the peripheral peer is authorised (for UI/diagnostics). */
    fun peripheralIsAuthed(deviceAddr: String): Boolean =
        peripheralStates[deviceAddr] is PeripheralState.Authed

    sealed interface CentralState {
        /** Got the claimed id, sent the challenge, waiting for the response. */
        data class AwaitingResponse(val claimedIdHex: String, val nonce: ByteArray) : CentralState

        /** The peer proved ownership of [peerIdHashHex] on this connection. */
        data class Authed(val peerIdHashHex: String) : CentralState
        data object Failed : CentralState
    }

    sealed interface PeripheralState {
        /** The peer sent its own id, waiting for the challenge. */
        data class AwaitingChallenge(val peerId: ByteArray) : PeripheralState

        /**
         * We answered the challenge (proved OURSELVES) and embedded [peerNonce] —
         * a counter challenge for the central. Waiting for its WRITE to AUTH_PEER_RESPONSE
         * (`SEC-BLE-SYMMETRIC-AUTH`). NOT `Authed`: the central has not yet proved
         * anything, and a data chunk is still dropped from here ([peripheralOnDataChunk]).
         */
        data class AwaitingPeerProof(val peerId: ByteArray, val peerNonce: ByteArray) : PeripheralState

        /** Auth ok — data chunks may be ingested. */
        data class Authed(val peerId: ByteArray) : PeripheralState
        data object Failed : PeripheralState
    }

    sealed interface AuthResult {
        /**
         * The peer passed (the signature of the one-off pair is valid). [addressVerified] now
         * is always `false` — `BLE-IDENTITY-CHAR-WORLD-READABLE` removed the binding of the
         * pair to the claimed address (nothing to check it against by construction);
         * recognising the permanent counterpart is up to the layer above, not BLE transport.
         */
        data class Ok(val addressVerified: Boolean) : AuthResult
        data class Reject(val reason: String) : AuthResult
    }

    sealed interface ChallengeOutcome {
        data class Respond(val payload: ByteArray) : ChallengeOutcome
        data class Reject(val reason: String) : ChallengeOutcome
    }

    sealed interface PeripheralIngestDecision {
        data class Forward(val peerId: ByteArray) : PeripheralIngestDecision
        data object Drop : PeripheralIngestDecision
    }

    companion object {
        /**
         * The width of the identity-hash is derived from [AddressWidth]
         * (WIDTH-DRIFT S1: the literal 16 diverged from `ble_peer_id()`
         * on the Rust side, which accepts exactly `ADDRESS_LEN` bytes).
         */
        val ID_LEN = AddressWidth.BYTES
        const val NONCE_LEN = 32
        const val SIG_LEN = 64
        const val PUB_LEN = 32
        const val RESPONSE_LEN = SIG_LEN + PUB_LEN + PUB_LEN // 128

        /**
         * `SEC-BLE-SYMMETRIC-AUTH`: combined AUTH_RESPONSE NOTIFY —
         * the peripheral's proof-of-self (`RESPONSE_LEN`) plus a counter nonce
         * ([NONCE_LEN]) for the central. The central answers with a [RESPONSE_LEN]-byte
         * proof in the same format (without the tail nonce — the central's proof does not need it;
         * it is confirmed by the very fact of a valid signature over the
         * passed nonce).
         */
        const val COMBINED_RESPONSE_LEN = RESPONSE_LEN + NONCE_LEN // 160

        private fun defaultNonce(): ByteArray {
            val b = ByteArray(NONCE_LEN)
            SecureRandom().nextBytes(b)
            return b
        }

        // `identityHashHex` (`SHA-256(x25519‖ed25519)[:ID_LEN]`) was removed together with
        // `BLE-AUTH-HASH-PQ-MISMATCH`. It was a SECOND copy of the address equation,
        // and a wrong one: after S8c the address also includes the ML-DSA key, which is
        // not in AUTH_RESPONSE. The copy did not lag behind the original — it never
        // matched it, so the central rejected every peer.
        // `BLE-IDENTITY-CHAR-WORLD-READABLE`: computing the address on the Kotlin side is
        // no longer possible and not needed at all — `bindingCallback`/`NodeApi.bleIdentityBinding`
        // went away together with the permanent pair; there is nothing to check against.
    }
}
