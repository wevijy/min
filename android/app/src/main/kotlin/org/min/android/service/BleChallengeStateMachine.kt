package org.min.android.service

import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import org.min.android.AddressWidth
import uniffi.min_ffi.BleEphemeralSignature
import uniffi.min_ffi.BleIdentityBinding

/**
 * SEC-BLE: pure-Kotlin state machine для Ed25519 challenge/response
 * аутентификации поверх GATT. Вынесен из [BleRadioManager] для unit-теста
 * без BLE-стэка (Robolectric не нужен).
 *
 * **Симметрична с 2026-09-01 (`SEC-BLE-SYMMETRIC-AUTH`).** До фикса central
 * челленджил peripheral, а peripheral отвечал и сразу переходил в `Authed`,
 * ничего не проверив о собеседнике: заявленный им `peerId` принимался без
 * пруфа, и вызывающий на этом основании заполнял карту маршрутизации
 * (`BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION-GATE-IS-FREE` — замерено:
 * атакующий, заявивший чужой id, доходил до `Authed` 5 из 5 попыток и
 * вытеснял запись настоящего пира). Теперь встречная проверка встроена в
 * тот же обмен: отвечая на challenge central'а, peripheral вкладывает
 * СВОЙ nonce в хвост NOTIFY; central обязан подписать его и вернуть proof
 * ВТОРЫМ WRITE'ом, прежде чем peripheral поставит `Authed`.
 *
 * Контракт ролей:
 *
 * Central (init pair via scan→connect→READ Identity-char):
 *   1) READ Identity-char → [ID_LEN]B `peerIdHash` (claimed)
 *   2) [centralOnIdentityClaimed] → 32B nonce, нужно WRITE в AUTH_CHALLENGE
 *   3) Subscribe AUTH_RESPONSE NOTIFY (ДО WRITE — иначе race)
 *   4) NOTIFY response, [COMBINED_RESPONSE_LEN]B = `sig||ed_pub||x25519_pub||peer_nonce`
 *      → [centralOnResponse] проверяет ДВА независимых вопроса о peripheral'е,
 *      оба считает Rust: «владеет ли он этой парой ключей» (Ed25519 verify) и
 *      «принадлежит ли пара объявленному адресу» ([bindingCallback]) → `Ok`/`Reject`.
 *   5) На `Ok` — [buildPeerProof] над хвостовым `peer_nonce` (последние
 *      [NONCE_LEN] байт payload'а), WRITE [RESPONSE_LEN]B в AUTH_PEER_RESPONSE:
 *      наш черёд доказать peripheral'у то же самое о себе.
 *
 * Peripheral (accept connect via GATT-server):
 *   1) Первый [ID_LEN]B WRITE в RX char (legacy handshake) → [peripheralOnIdWrite]
 *   2) WRITE в AUTH_CHALLENGE char (32B nonce) → [peripheralOnChallenge]
 *      → внутри: FFI sign(nonce) + own (ed_pub, x25519_pub) + свежий встречный
 *      nonce → NOTIFY response = sig||ed||x25519||peer_nonce ([COMBINED_RESPONSE_LEN]B)
 *      → state = `AwaitingPeerProof` (**не** `Authed` — central пока ничего
 *      не доказал; наш ответ доказывает лишь НАШУ личность, и это легитимно
 *      для кого угодно — тот же довод, что у READ Identity-char).
 *   3) WRITE в AUTH_PEER_RESPONSE char ([RESPONSE_LEN]B = `sig||ed||x25519`)
 *      → [peripheralOnPeerProof] проверяет ТЕ ЖЕ два вопроса о central'е
 *      (verify встречной подписи + [bindingCallback] заявленного на шаге 1
 *      `peerId`) → на успех state = `Authed`; до этого ВСЁ от peer'а
 *      дроп'ается, и вызывающему нельзя регистрировать пира в карте
 *      маршрутизации.
 *
 * Любое чанк-data до `Authed` — drop (state-machine gate); вызывающему
 * НЕЛЬЗЯ толкать в `nodeApi.ingestBleChunk` пока [centralIsAuthed]/
 * [peripheralIsAuthed] == false.
 *
 * **Остаётся принятым допущением, не новой дырой:** как и на central-плече,
 * [bindingCallback] для НЕЗНАКОМОГО пира отвечает `UNKNOWN_PEER`, и это
 * пропускает — сверять адрес не с чем, а держать BLE строже визиток
 * бессмысленно (то же рассуждение, что у [centralOnResponse]). Симметрия
 * закрывает вытеснение ЗНАКОМОГО пира (`bindingCallback` вернёт `MISMATCH`
 * на чужие ключи под его id), а не приём охоты за незнакомым.
 *
 * **Ключ обеих карт состояния — транспортный адрес соединения.** Заявленный
 * identity-hash ключом быть не может: его называет собеседник
 * (`BLE-CENTRAL-FSM-KEYED-BY-CLAIMED-ID`), и сосед, назвавшийся чужим id,
 * сбивал состояние уже проверенного пира.
 */
class BleChallengeStateMachine(
    /**
     * `BLE-IDENTITY-CHAR-WORLD-READABLE` плечо (б): (nonce) → одноразовые
     * (ed_pub, x25519_pub, sig) над этим nonce. Throws на FFI-ошибке. Общий
     * для обеих ролей: central подписывает встречный nonce peripheral'а тем
     * же способом, каким peripheral подписывает nonce central'а — сторона не
     * влияет на то, ЧТО подписывается. Одним вызовом, а не sign+pubkeys
     * раздельно: пара ключей рождается и умирает внутри FFI-вызова, отдельные
     * вызовы дали бы рассинхрон (подпись одной парой, pubkeys другой).
     */
    private val ephemeralSign: (nonce: ByteArray) -> BleEphemeralSignature,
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
     * Layout: sig(64) || ed_pub(32) || x25519_pub(32) || peer_nonce(32) =
     * [COMBINED_RESPONSE_LEN] байт — последние [NONCE_LEN] байт вызывающий
     * обязан после `Ok` подписать через [buildPeerProof] и WRITE'ить в
     * AUTH_PEER_RESPONSE (`SEC-BLE-SYMMETRIC-AUTH`, встречное плечо).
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
        if (response.size != COMBINED_RESPONSE_LEN) {
            centralStates[deviceAddr] = CentralState.Failed
            return AuthResult.Reject(
                "response len=${response.size}, expected $COMBINED_RESPONSE_LEN",
            )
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
     * Central: подписать `peer_nonce`, который peripheral вложил в хвост
     * combined AUTH_RESPONSE, и собрать [RESPONSE_LEN]B `sig||ed||x25519` —
     * тот же формат, каким peripheral доказывает СЕБЯ в [peripheralOnChallenge].
     * Вызывающий WRITE'ит результат в AUTH_PEER_RESPONSE. Throws на
     * FFI-ошибке (решение о дисконнекте — у вызывающего, как и везде на
     * central-плече: здесь FSM не хранит состояние для этого шага, подписать
     * встречный nonce можно без него).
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
     * Peripheral: первый [ID_LEN]B WRITE в RX — peer объявил свой identity-hash.
     * State: → `PeripheralAwaitingChallenge`. До challenge ВСЕ дальнейшие
     * WRITE дроп'аем (см. [peripheralOnDataChunk]).
     */
    fun peripheralOnIdWrite(deviceAddr: String, peerId: ByteArray) {
        if (peerId.size != ID_LEN) return
        peripheralStates[deviceAddr] = PeripheralState.AwaitingChallenge(peerId)
    }

    /**
     * Peripheral: WRITE в AUTH_CHALLENGE — 32B nonce. Подписываем, собираем
     * combined response (sig||ed||x25519||peer_nonce, [COMBINED_RESPONSE_LEN]B) —
     * последние [NONCE_LEN] байт наш ВСТРЕЧНЫЙ nonce central'у. State →
     * `AwaitingPeerProof`, **не** `Authed`: этот ответ доказывает лишь НАШУ
     * личность, central пока не доказал ничего (`SEC-BLE-SYMMETRIC-AUTH`).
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
        val es = try {
            ephemeralSign(nonce)
        } catch (t: Throwable) {
            peripheralStates[deviceAddr] = PeripheralState.Failed
            return ChallengeOutcome.Reject("sign threw: ${t.message}")
        }
        val (sig, edPub, xPub) = Triple(es.sig, es.edPub, es.x25519Pub)
        if (sig.size != SIG_LEN) {
            peripheralStates[deviceAddr] = PeripheralState.Failed
            return ChallengeOutcome.Reject("sig len=${sig.size}, expected $SIG_LEN")
        }
        if (edPub.size != PUB_LEN || xPub.size != PUB_LEN) {
            peripheralStates[deviceAddr] = PeripheralState.Failed
            return ChallengeOutcome.Reject("own pub keys bad len")
        }
        val peerNonce = rng()
        require(peerNonce.size == NONCE_LEN) { "peer nonce must be $NONCE_LEN bytes" }
        val response = ByteArray(COMBINED_RESPONSE_LEN)
        System.arraycopy(sig, 0, response, 0, SIG_LEN)
        System.arraycopy(edPub, 0, response, SIG_LEN, PUB_LEN)
        System.arraycopy(xPub, 0, response, SIG_LEN + PUB_LEN, PUB_LEN)
        System.arraycopy(peerNonce, 0, response, RESPONSE_LEN, NONCE_LEN)
        peripheralStates[deviceAddr] = PeripheralState.AwaitingPeerProof(state.peerId, peerNonce)
        return ChallengeOutcome.Respond(response)
    }

    /**
     * Peripheral: WRITE в AUTH_PEER_RESPONSE — central доказывает владение
     * `peerId`, которым представился первым write'ом в RX
     * ([peripheralOnIdWrite]). Symmetric-половина `SEC-BLE-SYMMETRIC-AUTH`:
     * до этого шага central проходил на пустом месте, и та же дыра пускала
     * ЛЮБОГО заявленного адреса в `Authed`
     * (`BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION-GATE-IS-FREE` — замерено
     * 5 из 5). Только теперь можно ставить `Authed`, и только теперь
     * вызывающему можно регистрировать пира в карте маршрутизации.
     * Возвращает [AuthResult] — та же семантика, что у [centralOnResponse]:
     * [AuthResult.Ok.addressVerified] `false` значит «ML-DSA-ключа пира нет,
     * сверять нечем» (права незнакомой визитки), а не «сверка провалилась».
     */
    fun peripheralOnPeerProof(deviceAddr: String, proof: ByteArray): AuthResult {
        val state = peripheralStates[deviceAddr]
        if (state !is PeripheralState.AwaitingPeerProof) {
            return AuthResult.Reject("peer proof in state=$state")
        }
        if (proof.size != RESPONSE_LEN) {
            peripheralStates[deviceAddr] = PeripheralState.Failed
            return AuthResult.Reject("peer proof len=${proof.size}, expected $RESPONSE_LEN")
        }
        val sig = proof.copyOfRange(0, SIG_LEN)
        val edPub = proof.copyOfRange(SIG_LEN, SIG_LEN + PUB_LEN)
        val xPub = proof.copyOfRange(SIG_LEN + PUB_LEN, RESPONSE_LEN)

        val sigOk = try {
            verifyCallback(edPub, xPub, state.peerNonce, sig)
        } catch (t: Throwable) {
            peripheralStates[deviceAddr] = PeripheralState.Failed
            return AuthResult.Reject("verify threw: ${t.message}")
        }
        if (!sigOk) {
            peripheralStates[deviceAddr] = PeripheralState.Failed
            return AuthResult.Reject("Ed25519 verify failed")
        }
        val claimedIdHex = state.peerId.bleIdHex()
        val binding = try {
            bindingCallback(claimedIdHex, edPub, xPub)
        } catch (t: Throwable) {
            peripheralStates[deviceAddr] = PeripheralState.Failed
            return AuthResult.Reject("binding threw: ${t.message}")
        }
        return when (binding) {
            BleIdentityBinding.MISMATCH -> {
                peripheralStates[deviceAddr] = PeripheralState.Failed
                AuthResult.Reject("identity binding mismatch for claimed=$claimedIdHex")
            }
            BleIdentityBinding.VERIFIED -> {
                peripheralStates[deviceAddr] = PeripheralState.Authed(state.peerId)
                AuthResult.Ok(addressVerified = true)
            }
            BleIdentityBinding.UNKNOWN_PEER -> {
                peripheralStates[deviceAddr] = PeripheralState.Authed(state.peerId)
                AuthResult.Ok(addressVerified = false)
            }
        }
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

        /**
         * Мы ответили на challenge (доказали СЕБЯ) и вложили [peerNonce] —
         * встречный challenge central'у. Ждём его WRITE в AUTH_PEER_RESPONSE
         * (`SEC-BLE-SYMMETRIC-AUTH`). НЕ `Authed`: central пока ничего не
         * доказал, data-chunk отсюда всё ещё дропается ([peripheralOnDataChunk]).
         */
        data class AwaitingPeerProof(val peerId: ByteArray, val peerNonce: ByteArray) : PeripheralState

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

        /**
         * `SEC-BLE-SYMMETRIC-AUTH`: combined AUTH_RESPONSE NOTIFY —
         * peripheral'ов proof-of-self (`RESPONSE_LEN`) плюс встречный nonce
         * ([NONCE_LEN]) central'у. Central отвечает [RESPONSE_LEN]-байтовым
         * proof'ом того же формата (без хвостового nonce — он центральному
         * proof'у не нужен, его подтверждает сам факт валидной подписи над
         * переданным nonce'ом).
         */
        const val COMBINED_RESPONSE_LEN = RESPONSE_LEN + NONCE_LEN // 160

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
