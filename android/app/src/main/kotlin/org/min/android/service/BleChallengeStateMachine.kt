package org.min.android.service

import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import org.min.android.AddressWidth
import uniffi.min_ffi.BleIdentityBinding

/**
 * SEC-BLE: pure-Kotlin state machine для Ed25519 challenge/response
 * аутентификации поверх GATT. Вынесен из [BleRadioManager] для unit-теста
 * без BLE-стэка (Robolectric не нужен).
 *
 * **Проверка односторонняя, «mutual» здесь стояло неверно.** Контракт ниже
 * это и показывает: челлендж шлёт только central, а peripheral переходит в
 * `Authed` по факту ответа на чужой челлендж, ничего не проверив о
 * собеседнике (`SEC-BLE-SYMMETRIC-AUTH`).
 *
 * Контракт ролей:
 *
 * Central (init pair via scan→connect→READ Identity-char):
 *   1) READ Identity-char → [ID_LEN]B `peerIdHash` (claimed)
 *   2) [centralOnIdentityClaimed] → 32B nonce, нужно WRITE в AUTH_CHALLENGE
 *   3) Subscribe AUTH_RESPONSE NOTIFY (ДО WRITE — иначе race)
 *   4) NOTIFY response → [centralOnResponse] передаёт `sig||ed_pub||x25519_pub`
 *      → внутри ДВА независимых вопроса, оба считает Rust: «владеет ли пир этой
 *      парой ключей» (Ed25519 verify) и «принадлежит ли пара объявленному
 *      адресу» ([bindingCallback]) → итог `Authed` / `Failed`.
 *
 * Peripheral (accept connect via GATT-server):
 *   1) Первый [ID_LEN]B WRITE в RX char (legacy handshake) → [peripheralOnIdWrite]
 *   2) WRITE в AUTH_CHALLENGE char (32B nonce) → [peripheralOnChallenge]
 *      → внутри: FFI sign(nonce) + own (ed_pub, x25519_pub)
 *      → NOTIFY response = sig||ed||x25519 (96B + 32B = 128B)
 *      → state = `Authed`; до этого ВСЁ от peer'а дроп'ается.
 *
 * Любое чанк-data до `Authed` — drop (state-machine gate); вызывающему
 * НЕЛЬЗЯ толкать в `nodeApi.ingestBleChunk` пока [centralIsAuthed]/
 * [peripheralIsAuthed] == false.
 *
 * **Ключ обеих карт состояния — транспортный адрес соединения.** Заявленный
 * identity-hash ключом быть не может: его называет собеседник
 * (`BLE-CENTRAL-FSM-KEYED-BY-CLAIMED-ID`), и сосед, назвавшийся чужим id,
 * сбивал состояние уже проверенного пира.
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
    /**
     * binding callback: (claimed_id_hash_hex, peer_ed, peer_x) → привязка пары
     * ключей к объявленному адресу. Считает **Rust**
     * (`NodeApi.bleIdentityBinding`) — у него единственная копия уравнения
     * адреса и доступ к ML-DSA-ключу пира из store'а. Throws на FFI-ошибке.
     */
    private val bindingCallback: (
        peerIdHashHex: String,
        peerEd: ByteArray,
        peerX: ByteArray,
    ) -> BleIdentityBinding,
    /** own (ed_pub, x25519_pub) — peripheral возвращает в response. */
    private val ownPubKeys: () -> Pair<ByteArray, ByteArray>,
    /** RNG для nonce. Тест может подменить на детерминированный. */
    private val rng: () -> ByteArray = { defaultNonce() },
) {
    /**
     * Central state — ключ **транспортный адрес**, не заявленный id.
     *
     * `BLE-CENTRAL-FSM-KEYED-BY-CLAIMED-ID`: ключом был hex, который прислал
     * сам собеседник, поэтому сосед, назвавшийся чужим id, затирал `Authed`
     * уже проверенного пира и его чанки начинали молча дропаться. Адрес
     * соединения приходит от стека, подделать его в рамках одного линка
     * нельзя; заявленная личность живёт **полем** состояния и проверяется
     * привязкой.
     */
    private val centralStates = ConcurrentHashMap<String, CentralState>()

    // --- peripheral state (по device address) ---
    private val peripheralStates = ConcurrentHashMap<String, PeripheralState>()

    /**
     * Central: получили identity-hash peer'а из READ Identity-char на
     * соединении [deviceAddr]. Возвращает 32B nonce, который вызывающему нужно
     * WRITE в AUTH_CHALLENGE. State: → `CentralAwaitingResponse`.
     */
    fun centralOnIdentityClaimed(deviceAddr: String, peerIdHashHex: String): ByteArray {
        val nonce = rng()
        require(nonce.size == NONCE_LEN) { "nonce must be $NONCE_LEN bytes" }
        centralStates[deviceAddr] = CentralState.AwaitingResponse(peerIdHashHex, nonce)
        return nonce
    }

    /**
     * Central: получили AUTH_RESPONSE NOTIFY на соединении [deviceAddr].
     * Layout: sig(64) || ed_pub(32) || x25519_pub(32) = 128 байт.
     * Возвращает [AuthResult]:
     * - [AuthResult.Ok] — подпись валидна; `addressVerified` говорит, удалось ли
     *   ещё и сверить адрес → можно subscribe TX + write own_id в RX.
     * - [AuthResult.Reject] — bad length / verify fail / подмена адреса → drop peer.
     */
    fun centralOnResponse(deviceAddr: String, response: ByteArray): AuthResult {
        val state = centralStates[deviceAddr]
        if (state !is CentralState.AwaitingResponse) {
            return AuthResult.Reject("unexpected response in state=$state")
        }
        val peerIdHashHex = state.claimedIdHex
        if (response.size != RESPONSE_LEN) {
            centralStates[deviceAddr] = CentralState.Failed
            return AuthResult.Reject("response len=${response.size}, expected $RESPONSE_LEN")
        }
        val sig = response.copyOfRange(0, 64)
        val edPub = response.copyOfRange(64, 96)
        val xPub = response.copyOfRange(96, 128)

        // 1) Verify Ed25519 над bound payload (внутри FFI).
        val sigOk = try {
            verifyCallback(edPub, xPub, state.nonce, sig)
        } catch (t: Throwable) {
            centralStates[deviceAddr] = CentralState.Failed
            return AuthResult.Reject("verify threw: ${t.message}")
        }
        if (!sigOk) {
            centralStates[deviceAddr] = CentralState.Failed
            return AuthResult.Reject("Ed25519 verify failed")
        }
        // 2) Привязка пары ключей к объявленному адресу. Считает Rust: адрес =
        //    SHA-256(x‖ed‖ML-DSA)[:ADDRESS_LEN], а ML-DSA-ключ пира лежит в
        //    store'е и по GATT не ездит (1952 Б не влезут, и сборка фрагментов
        //    ДО аутентификации была бы хуже, чем отсутствие сверки).
        val binding = try {
            bindingCallback(peerIdHashHex, edPub, xPub)
        } catch (t: Throwable) {
            centralStates[deviceAddr] = CentralState.Failed
            return AuthResult.Reject("binding threw: ${t.message}")
        }
        return when (binding) {
            BleIdentityBinding.MISMATCH -> {
                centralStates[deviceAddr] = CentralState.Failed
                AuthResult.Reject("identity binding mismatch for claimed=$peerIdHashHex")
            }
            // Знакомый пир доказал владение адресом.
            BleIdentityBinding.VERIFIED -> {
                centralStates[deviceAddr] = CentralState.Authed(peerIdHashHex)
                AuthResult.Ok(addressVerified = true)
            }
            // PQ-ключа пира у нас нет ⇒ сверять адрес НЕ с чем. Пропускаем с
            // теми же правами, что у незнакомой визитки (`handle_incoming_announce`):
            // линк есть, путь пишется, личность закроет бандл. Делать BLE строже
            // визиток бессмысленно — для той же записи в path-table атакующему
            // достаточно прислать визитку.
            BleIdentityBinding.UNKNOWN_PEER -> {
                centralStates[deviceAddr] = CentralState.Authed(peerIdHashHex)
                AuthResult.Ok(addressVerified = false)
            }
        }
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

    /** Central: data-chunk пришёл через TX NOTIFY на соединении [deviceAddr]. */
    fun centralIsAuthed(deviceAddr: String): Boolean =
        centralStates[deviceAddr] is CentralState.Authed

    /**
     * Личность, доказанная на соединении [deviceAddr], либо `null`, если
     * handshake ещё не прошёл. Отдаём hex ИЗ состояния, а не из карты
     * «identity → gatt»: обратный поиск по заявленному id и был поверхностью
     * `BLE-CENTRAL-FSM-KEYED-BY-CLAIMED-ID`.
     */
    fun centralAuthedPeer(deviceAddr: String): String? =
        (centralStates[deviceAddr] as? CentralState.Authed)?.peerIdHashHex

    /** Освободить state по дисконнекту соединения. */
    fun forgetCentral(deviceAddr: String) {
        centralStates.remove(deviceAddr)
    }

    fun forgetPeripheral(deviceAddr: String) {
        peripheralStates.remove(deviceAddr)
    }

    /** Узнать, авторизован ли peripheral peer (для UI/диагностики). */
    fun peripheralIsAuthed(deviceAddr: String): Boolean =
        peripheralStates[deviceAddr] is PeripheralState.Authed

    sealed interface CentralState {
        /** Получили claimed id, отправили challenge, ждём response. */
        data class AwaitingResponse(val claimedIdHex: String, val nonce: ByteArray) : CentralState

        /** Пир доказал владение [peerIdHashHex] на этом соединении. */
        data class Authed(val peerIdHashHex: String) : CentralState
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
        /**
         * Пир прошёл. [addressVerified] — сошёлся ли объявленный адрес с его
         * ключами: `false` означает «его ML-DSA-ключа у нас пока нет, сверять
         * было не с чем», а НЕ «сверка провалилась» (это [Reject]).
         *
         * Флаг живёт в `Ok`, а не схлопнут в него, намеренно: двузначный ответ
         * позволил бы вызывающему прочитать «не с чем сверить» как «проверено»
         * — ровно та ошибка, из-за которой `BLE-AUTH-HASH-PQ-MISMATCH` и возник.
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

        // `identityHashHex` (`SHA-256(x25519‖ed25519)[:ID_LEN]`) удалён вместе с
        // `BLE-AUTH-HASH-PQ-MISMATCH`. Это была ВТОРАЯ копия уравнения адреса,
        // причём неверная: после S8c в адрес входит ещё и ML-DSA-ключ, которого
        // в AUTH_RESPONSE нет. Копия не отставала от оригинала — она никогда с
        // ним и не совпадала, поэтому central отвергал каждого пира.
        // Считать адрес на Kotlin-стороне больше нечем и не нужно: единственный
        // источник — `NodeApi.bleIdentityBinding` (см. [bindingCallback]).
    }
}
