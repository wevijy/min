package org.min.android.service

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import org.min.android.AddressWidth

/**
 * SEC-BLE: pure-Kotlin state machine для Ed25519 challenge/response
 * mutual-auth поверх GATT. Вынесен из [BleRadioManager] для unit-теста
 * без BLE-стэка (Robolectric не нужен).
 *
 * Контракт ролей:
 *
 * Central (init pair via scan→connect→READ Identity-char):
 *   1) READ Identity-char → [ID_LEN]B `peerIdHash` (claimed)
 *   2) [centralOnIdentityClaimed] → 32B nonce, нужно WRITE в AUTH_CHALLENGE
 *   3) Subscribe AUTH_RESPONSE NOTIFY (ДО WRITE — иначе race)
 *   4) NOTIFY response → [centralOnResponse] передаёт `sig||ed_pub||x25519_pub`
 *      → внутри: verify через FFI + sub-check `SHA256(x25519||ed)[:ID_LEN] ==
 *      peerIdHash` → итог `Authed` / `Failed`.
 *
 * Peripheral (accept connect via GATT-server):
 *   1) Первый [ID_LEN]B WRITE в RX char (legacy handshake) → [peripheralOnIdWrite]
 *   2) WRITE в AUTH_CHALLENGE char (32B nonce) → [peripheralOnChallenge]
 *      → внутри: FFI sign(nonce) + own (ed_pub, x25519_pub)
 *      → NOTIFY response = sig||ed||x25519 (96B + 32B = 128B)
 *      → state = `Authed`; до этого ВСЁ от peer'а дроп'ается.
 *
 * Любое чанк-data до `Authed` — drop (state-machine gate); вызывающему
 * НЕЛЬЗЯ толкать в `nodeApi.ingestBleChunk` пока [isAuthed] == false.
 */
class BleChallengeStateMachine(
    /** sign callback: (identityName, nonce) → 64B sig. Throws на FFI-ошибке. */
    private val signCallback: (nonce: ByteArray) -> ByteArray,
    /** verify callback: (peer_ed, peer_x, nonce, sig) → true/false. */
    private val verifyCallback: (
        peerEd: ByteArray,
        peerX: ByteArray,
        nonce: ByteArray,
        sig: ByteArray,
    ) -> Boolean,
    /** own (ed_pub, x25519_pub) — peripheral возвращает в response. */
    private val ownPubKeys: () -> Pair<ByteArray, ByteArray>,
    /** RNG для nonce. Тест может подменить на детерминированный. */
    private val rng: () -> ByteArray = { defaultNonce() },
) {
    // --- central state (по peer identity-hash, hex) ---
    private val centralStates = ConcurrentHashMap<String, CentralState>()

    // --- peripheral state (по device address) ---
    private val peripheralStates = ConcurrentHashMap<String, PeripheralState>()

    /**
     * Central: получили identity-hash peer'а из READ Identity-char.
     * Возвращает 32B nonce, который вызывающему нужно WRITE в AUTH_CHALLENGE.
     * State: → `CentralAwaitingResponse`.
     */
    fun centralOnIdentityClaimed(peerIdHashHex: String): ByteArray {
        val nonce = rng()
        require(nonce.size == NONCE_LEN) { "nonce must be $NONCE_LEN bytes" }
        centralStates[peerIdHashHex] = CentralState.AwaitingResponse(nonce)
        return nonce
    }

    /**
     * Central: получили AUTH_RESPONSE NOTIFY. Layout: sig(64) || ed_pub(32)
     * || x25519_pub(32) = 128 байт. Возвращает [AuthResult]:
     * - [AuthResult.Ok] — verify ok И identity_hash совпал → можно subscribe
     *   TX + write own_id в RX.
     * - [AuthResult.Reject] — bad length/verify fail/hash mismatch → drop peer.
     */
    fun centralOnResponse(peerIdHashHex: String, response: ByteArray): AuthResult {
        val state = centralStates[peerIdHashHex]
        if (state !is CentralState.AwaitingResponse) {
            return AuthResult.Reject("unexpected response in state=$state")
        }
        if (response.size != RESPONSE_LEN) {
            centralStates[peerIdHashHex] = CentralState.Failed
            return AuthResult.Reject("response len=${response.size}, expected $RESPONSE_LEN")
        }
        val sig = response.copyOfRange(0, 64)
        val edPub = response.copyOfRange(64, 96)
        val xPub = response.copyOfRange(96, 128)

        // 1) Verify Ed25519 над bound payload (внутри FFI).
        val sigOk = try {
            verifyCallback(edPub, xPub, state.nonce, sig)
        } catch (t: Throwable) {
            centralStates[peerIdHashHex] = CentralState.Failed
            return AuthResult.Reject("verify threw: ${t.message}")
        }
        if (!sigOk) {
            centralStates[peerIdHashHex] = CentralState.Failed
            return AuthResult.Reject("Ed25519 verify failed")
        }
        // 2) Sub-check: identity_hash = SHA256(x25519 || ed25519)[:ID_LEN].
        //    Без этого attacker подсунет свою keypair к чужому id-hash.
        val recomputedHash = identityHashHex(xPub, edPub)
        if (recomputedHash != peerIdHashHex.lowercase()) {
            centralStates[peerIdHashHex] = CentralState.Failed
            return AuthResult.Reject(
                "identity_hash mismatch: claimed=$peerIdHashHex recomputed=$recomputedHash",
            )
        }
        centralStates[peerIdHashHex] = CentralState.Authed
        return AuthResult.Ok
    }

    /**
     * Peripheral: первый [ID_LEN]B WRITE в RX — peer объявил свой identity-hash.
     * State: → `PeripheralAwaitingChallenge`. До challenge ВСЕ дальнейшие
     * WRITE дроп'аем (см. [peripheralOnDataChunk]).
     */
    fun peripheralOnIdWrite(deviceAddr: String, peerId: ByteArray) {
        if (peerId.size != ID_LEN) return
        peripheralStates[deviceAddr] = PeripheralState.AwaitingChallenge(peerId)
    }

    /**
     * Peripheral: WRITE в AUTH_CHALLENGE — 32B nonce. Подписываем,
     * собираем response (sig||ed||x25519), state → `Authed`.
     * Возвращает [ChallengeOutcome]:
     * - [ChallengeOutcome.Respond] — payload готов к NOTIFY в AUTH_RESPONSE.
     * - [ChallengeOutcome.Reject] — preconditions нарушены (drop соединение).
     */
    fun peripheralOnChallenge(deviceAddr: String, nonce: ByteArray): ChallengeOutcome {
        val state = peripheralStates[deviceAddr]
        if (state !is PeripheralState.AwaitingChallenge) {
            return ChallengeOutcome.Reject("challenge in state=$state")
        }
        if (nonce.size != NONCE_LEN) {
            peripheralStates[deviceAddr] = PeripheralState.Failed
            return ChallengeOutcome.Reject("nonce len=${nonce.size}, expected $NONCE_LEN")
        }
        val sig = try {
            signCallback(nonce)
        } catch (t: Throwable) {
            peripheralStates[deviceAddr] = PeripheralState.Failed
            return ChallengeOutcome.Reject("sign threw: ${t.message}")
        }
        if (sig.size != SIG_LEN) {
            peripheralStates[deviceAddr] = PeripheralState.Failed
            return ChallengeOutcome.Reject("sig len=${sig.size}, expected $SIG_LEN")
        }
        val (edPub, xPub) = ownPubKeys()
        if (edPub.size != PUB_LEN || xPub.size != PUB_LEN) {
            peripheralStates[deviceAddr] = PeripheralState.Failed
            return ChallengeOutcome.Reject("own pub keys bad len")
        }
        val response = ByteArray(RESPONSE_LEN)
        System.arraycopy(sig, 0, response, 0, SIG_LEN)
        System.arraycopy(edPub, 0, response, SIG_LEN, PUB_LEN)
        System.arraycopy(xPub, 0, response, SIG_LEN + PUB_LEN, PUB_LEN)
        peripheralStates[deviceAddr] = PeripheralState.Authed(state.peerId)
        return ChallengeOutcome.Respond(response)
    }

    /**
     * Peripheral: data-chunk пришёл в RX (не первый [ID_LEN]B). Вызывающий
     * пересылает в `nodeApi.ingestBleChunk` ТОЛЬКО если возвращается
     * [PeripheralIngestDecision.Forward]; иначе — drop.
     */
    fun peripheralOnDataChunk(deviceAddr: String): PeripheralIngestDecision =
        when (val s = peripheralStates[deviceAddr]) {
            is PeripheralState.Authed -> PeripheralIngestDecision.Forward(s.peerId)
            else -> PeripheralIngestDecision.Drop
        }

    /** Central: data-chunk пришёл через TX NOTIFY. */
    fun centralIsAuthed(peerIdHashHex: String): Boolean =
        centralStates[peerIdHashHex] is CentralState.Authed

    /** Освободить state по дисконнекту peer'а. */
    fun forgetCentral(peerIdHashHex: String) {
        centralStates.remove(peerIdHashHex)
    }

    fun forgetPeripheral(deviceAddr: String) {
        peripheralStates.remove(deviceAddr)
    }

    /** Узнать, авторизован ли peripheral peer (для UI/диагностики). */
    fun peripheralIsAuthed(deviceAddr: String): Boolean =
        peripheralStates[deviceAddr] is PeripheralState.Authed

    sealed interface CentralState {
        /** Получили claimed id, отправили challenge, ждём response. */
        data class AwaitingResponse(val nonce: ByteArray) : CentralState
        data object Authed : CentralState
        data object Failed : CentralState
    }

    sealed interface PeripheralState {
        /** Peer прислал own id, ждём challenge. */
        data class AwaitingChallenge(val peerId: ByteArray) : PeripheralState
        /** Auth ok — можно ingest'ить data chunks. */
        data class Authed(val peerId: ByteArray) : PeripheralState
        data object Failed : PeripheralState
    }

    sealed interface AuthResult {
        data object Ok : AuthResult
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
         * Ширина identity-hash — производна от [AddressWidth]
         * (WIDTH-DRIFT S1: литерал 16 расходился с `ble_peer_id()`
         * на Rust-стороне, принимающим ровно `ADDRESS_LEN` байт).
         */
        val ID_LEN = AddressWidth.BYTES
        const val NONCE_LEN = 32
        const val SIG_LEN = 64
        const val PUB_LEN = 32
        const val RESPONSE_LEN = SIG_LEN + PUB_LEN + PUB_LEN // 128

        private fun defaultNonce(): ByteArray {
            val b = ByteArray(NONCE_LEN)
            SecureRandom().nextBytes(b)
            return b
        }

        /**
         * `SHA-256(x25519_pub || ed25519_pub)[:ID_LEN]` в hex (lowercase).
         *
         * ⚠️ Это зеркало **unbound**-варианта `PublicIdentity::hash()`. После
         * S8c адрес bound-identity считается как
         * `SHA-256(x25519 || ed25519 || ML-DSA-65_pub)[:ADDRESS_LEN]`, а
         * ML-DSA-ключа в AUTH_RESPONSE (128 Б: sig‖ed‖x25519) нет ⇒ sub-check
         * в [centralOnResponse] на живых identity не сойдётся никогда. Ширина
         * тут приведена в порядок (WIDTH-DRIFT S1), но сам preimage —
         * отдельный открытый вопрос BLE-протокола, не width-класс.
         */
        fun identityHashHex(x25519Pub: ByteArray, ed25519Pub: ByteArray): String {
            val md = MessageDigest.getInstance("SHA-256")
            md.update(x25519Pub)
            md.update(ed25519Pub)
            val digest = md.digest()
            return buildString(ID_LEN * 2) {
                for (i in 0 until ID_LEN) {
                    val b = digest[i].toInt() and 0xff
                    append(HEX[b ushr 4])
                    append(HEX[b and 0x0f])
                }
            }
        }

        private val HEX = "0123456789abcdef".toCharArray()
    }
}
