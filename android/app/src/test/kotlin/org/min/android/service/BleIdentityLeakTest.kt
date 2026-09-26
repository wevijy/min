// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.AddressWidth
import uniffi.min_ffi.BleEphemeralSignature

/**
 * `BLE-IDENTITY-CHAR-WORLD-READABLE` — **ЗАМЕР УТЕЧКИ, НЕ ОДОБРЕНИЕ.**
 *
 * Тест зелёный потому, что он пинит СЕГОДНЯШНЕЕ поведение, а не потому, что
 * поведение правильное. Он утверждает ровно одно: посторонний, не знающий о
 * нас ничего и ничем себя не подтвердивший, доводит peripheral-плечо
 * рукопожатия до конца, предъявив ТОЛЬКО две правильные ДЛИНЫ — 24-байтовый
 * write в RX и 32-байтовый nonce в `AUTH_CHALLENGE` (характеристика заведена
 * с `PERMISSION_WRITE`, не `PERMISSION_WRITE_ENCRYPTED`:
 * `BleRadioManager.kt:465-469`) — и уносит 64 байта наших долгоживущих
 * публичных ключей, одних и тех же от соединения к соединению.
 *
 * **Что НЕ перевернулось `SEC-BLE-SYMMETRIC-AUTH` (2026-09-01).** Фикс
 * добавил central'у встречное доказательство ДО `Authed`/регистрации в
 * `serverDeviceById`, но НЕ до самого ответа на challenge — peripheral по
 * прежнему отвечает кому угодно, предъявившему только две правильные длины
 * (это легитимно само по себе: ответ доказывает НАШУ личность, а не
 * central'ову, тот же довод, что у READ Identity-char). Поэтому головная
 * строка [strangerReachesRespondAndTakesBothOurPublicKeys] —
 * `assertTrue("...", outcome is BleChallengeStateMachine.ChallengeOutcome.Respond)`
 * — **осталась истинной**, только длина ответа выросла с 128 до
 * `BleChallengeStateMachine.COMBINED_RESPONSE_LEN` (160: те же 64B подписи +
 * 64B наших ключей + новые 32B встречного nonce). Мировая читаемость
 * identity — отдельная, НЕ моя строка (`BLE-IDENTITY-CHAR-WORLD-READABLE`,
 * P1 privacy, решения не имеет); закрывать её значило бы менять порядок
 * challenge/response, а не то, что происходит ПОСЛЕ него.
 *
 * **Что перевернулось.** [strangerAlsoOpensTheDataPathUnderAClaimedAddress] —
 * до фикса один ответ на challenge открывал data-путь (`Authed` сразу).
 * Теперь `Authed` ставит только `peripheralOnPeerProof` (второй раунд,
 * central доказывает владение claimed id) — эта же дыра была общим корнем с
 * `BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION-GATE-IS-FREE`
 * (см. `BleServerDeviceMapEvictionTest`, `BleSymmetricAuthTest`).
 *
 * **Чего тест НЕ утверждает.** Он не утверждает, что из утёкших 64 байт
 * выводится адрес. Не выводится: адрес — `SHA-256(X25519‖Ed25519‖ML-DSA-65)`
 * (`crates/min-identity/src/lib.rs:556-566`), а ML-DSA-ключ (1952 Б) по GATT
 * не ездит вовсе. Отдельный прибор на это уже стоит в Rust —
 * `min-identity` `tests::identity_roundtrip_bytes` со строкой
 * `assert_ne!(unbound.hash(), pub_id.hash(), "core-hash != binding-hash")`
 * (`lib.rs:795`). Уравнение адреса здесь не считается и считаться не должно
 * (`BLE-AUTH-HASH-PQ-MISMATCH`: вторая копия уравнения на Kotlin-стороне уже
 * была и была неверной). Вред тут другой и он от вывода адреса не зависит:
 * 64 байта сами по себе — стабильный идентификатор, переживающий ротацию RPA.
 *
 * **`BLE-IDENTITY-CHAR-WORLD-READABLE` закрыт этим же коммитом** — в проде.
 * Оба плеча (READ Identity-char/RX-write под (а), `ed_pub`/`x25519_pub` в
 * AUTH_RESPONSE/AUTH_PEER_RESPONSE под (б)) теперь чеканят/подписывают
 * одноразовым значением на КАЖДОЕ соединение — [linkLabel]/`mintLinkLabel`
 * и `uniffi.min_ffi.bleEphemeralSign` соответственно.
 * [linkLabelMintsFiftyDistinctLabelsNoneEqualToOwnId] меряет это ПРЯМО (зовёт
 * реальный `mintLinkLabel` — чистый Kotlin, без FFI). [ephemeralSignMintsFiftyDistinctTails]
 * меряет только СЕАМ: `testDebugUnitTest` — голый JVM, реальную нативную FFI
 * (`.so` — android-таргет) сюда позвать нельзя, поэтому рука проверяет, что
 * FSM честно проводит на wire РАЗНОЕ, если ей на каждый вызов подсовывать
 * разное — то, что настоящий `ble_ephemeral_sign` и делает на своей стороне
 * границы (там же и его собственный тест —
 * `min-ffi/tests/sign_verify_roundtrip.rs`). Остальные руки этого файла
 * ([strangerReachesRespondAndTakesBothOurPublicKeys] и другие) специально
 * держат `machine()`'s `ephemeralSign` константным — они проверяют СВОЙСТВО
 * FSM (дословно проводит, что дали), не конкретное прод-значение.
 */
class BleIdentityLeakTest {

    /** Наши долгоживущие публичные ключи. Различимые, чтобы промах был виден. */
    private val ownEdPub = ByteArray(32) { 0xE0.toByte() }
    private val ownXPub = ByteArray(32) { 0x11 }

    /** Наш адрес — то, что `BleRadioManager` отдаёт из Identity-char (`:550`). */
    private val ownAdvertisedId = ByteArray(AddressWidth.BYTES) { i -> (0x40 + i).toByte() }

    /** Байты, которые посторонний пишет первым write'ом. Ни с кем не связаны. */
    private fun strangerClaim(fill: Int) = ByteArray(AddressWidth.BYTES) { fill.toByte() }

    /**
     * Счётчики вызовов — справка об ИСПОЛНЕНИИ, а не об отсутствии исключения.
     * `sign` > 0 значит, что переход реально прошёл (мы подписали чужой nonce);
     * `verify` == 0 значит, что о собеседнике не спрошено ничего.
     */
    private class Probe {
        var sign = 0
        var verify = 0
    }

    /**
     * Общая FSM-заглушка: `ephemeralSign` отдаёт КОНСТАНТНУЮ пару
     * (`ownEdPub`/`ownXPub`) на любой вызов — чистая проверка того, что FSM
     * дословно проводит на wire то, что ей подсунули, безотносительно того,
     * откуда это взято. `uniffi.min_ffi.bleEphemeralSign` — настоящую FFI —
     * сюда звать нельзя: `testDebugUnitTest` — голый JVM без Robolectric,
     * нативная `.so` (android-таргет, arm64-v8a/x86_64) для него не грузится
     * ни при одном вызове в этом файле, и такого прецедента нет ни в одном
     * соседнем тесте (все они то же самое подделывают — `fakeSign`/
     * `fakeVerify` рядом). Про-варьирующий пер-соединение сценарий —
     * [ephemeralSignMintsFiftyDistinctTails], у него СВОЯ, отдельная от
     * `machine()` заглушка.
     */
    private fun machine(probe: Probe): BleChallengeStateMachine =
        BleChallengeStateMachine(
            ephemeralSign = { nonce ->
                probe.sign++
                // Детерминированная 64-байтовая «подпись»: содержимое роли не
                // играет, играет длина — её единственную FSM и проверяет.
                BleEphemeralSignature(
                    edPub = ownEdPub,
                    x25519Pub = ownXPub,
                    sig = ByteArray(BleChallengeStateMachine.SIG_LEN) { i ->
                        (nonce[i % nonce.size] + i).toByte()
                    },
                )
            },
            verifyCallback = { _, _, _, _ ->
                probe.verify++
                true
            },
        )

    /**
     * Вопросы 1 и 2 разом: чего требует peripheral и что уносит посторонний.
     *
     * Печатает числа и сверяет их — «не упало» здесь ничего не значило бы,
     * потому что сегодняшнее поведение как раз и есть успешный проход.
     */
    @Test
    fun strangerReachesRespondAndTakesBothOurPublicKeys() {
        val probe = Probe()
        val fsm = machine(probe)
        val addr = "AA:BB:CC:00:00:01"
        val claim = strangerClaim(0xA7)
        val nonce = ByteArray(BleChallengeStateMachine.NONCE_LEN) { 0x5C }

        fsm.peripheralOnIdWrite(addr, claim)
        val outcome = fsm.peripheralOnChallenge(addr, nonce)

        println(
            "[LEAK] заявлено=${claim.size}B (${claim.toHexString()}) " +
                "nonce=${nonce.size}B → исход=${outcome::class.simpleName}",
        )
        assertTrue(
            "СЕГОДНЯ незнакомец проходит; когда утечку закроют — здесь будет Reject",
            outcome is BleChallengeStateMachine.ChallengeOutcome.Respond,
        )
        val payload = (outcome as BleChallengeStateMachine.ChallengeOutcome.Respond).payload

        // Ключи лежат в фиксированных байтах SIG_LEN..RESPONSE_LEN; дальше
        // (RESPONSE_LEN..COMBINED_RESPONSE_LEN) — встречный nonce
        // (`SEC-BLE-SYMMETRIC-AUTH`), он на каждой сессии свой и к «утечке
        // долгоживущих ключей» отношения не имеет — не берём его в keyTail.
        val keyTail = payload.copyOfRange(
            BleChallengeStateMachine.SIG_LEN,
            BleChallengeStateMachine.RESPONSE_LEN,
        )
        println(
            "[LEAK] отдано ${payload.size}B = подпись ${BleChallengeStateMachine.SIG_LEN}B + " +
                "ключи ${keyTail.size}B + встречный nonce ${BleChallengeStateMachine.NONCE_LEN}B; " +
                "ed=${keyTail.copyOfRange(0, 32).toHexString()} x=${keyTail.copyOfRange(32, 64).toHexString()}",
        )
        assertEquals(
            "длина ответа (SEC-BLE-SYMMETRIC-AUTH: +32B встречного nonce)",
            BleChallengeStateMachine.COMBINED_RESPONSE_LEN,
            payload.size,
        )
        assertEquals("из них публичных ключей", 64, keyTail.size)
        assertArrayEquals("наш Ed25519 pub ушёл дословно", ownEdPub, keyTail.copyOfRange(0, 32))
        assertArrayEquals("наш X25519 pub ушёл дословно", ownXPub, keyTail.copyOfRange(32, 64))

        println(
            "[LEAK] справка об исполнении: sign=${probe.sign} verify=${probe.verify}",
        )
        assertEquals("мы ИСПОЛНИЛИ подпись чужого nonce (и выдачу ключей — один вызов)", 1, probe.sign)
        assertEquals("о собеседнике не спрошено ничего (verify)", 0, probe.verify)

        // Адрес в ответе не едет — его отдаёт другая характеристика.
        assertFalse(
            "адрес отдаётся Identity-char'ом отдельно, в 128B ответе его нет",
            payload.toHexString().contains(ownAdvertisedId.toHexString()),
        )
    }

    /**
     * Вопрос 1 со счётчиком рассмотренного: peripheral требует РОВНО две длины
     * и ничего кроме. Обе оси прометены целиком, а не выборочно.
     */
    @Test
    fun peripheralDemandsExactlyTwoLengthsAndNothingElse() {
        // Обе оси метутся целиком. Числа не литералами: ширина адреса приезжает
        // из Rust (`AddressWidth`), поэтому и границу оси, и счёт рассмотренного
        // считаем от самой оси — иначе они разойдутся при смене ширины молча.
        val sweep = 0..64
        assertTrue("ось обязана накрывать ширину адреса", AddressWidth.BYTES in sweep)
        assertTrue("ось обязана накрывать длину nonce", BleChallengeStateMachine.NONCE_LEN in sweep)

        val idLensAccepted = mutableListOf<Int>()
        var idLensExamined = 0
        for (n in sweep) {
            idLensExamined++
            val probe = Probe()
            val fsm = machine(probe)
            val addr = "AA:BB:CC:01:00:%02x".format(n)
            fsm.peripheralOnIdWrite(addr, ByteArray(n) { 0x33 })
            val outcome = fsm.peripheralOnChallenge(
                addr,
                ByteArray(BleChallengeStateMachine.NONCE_LEN) { 0x77 },
            )
            if (outcome is BleChallengeStateMachine.ChallengeOutcome.Respond) idLensAccepted += n
        }

        val nonceLensAccepted = mutableListOf<Int>()
        var nonceLensExamined = 0
        for (n in sweep) {
            nonceLensExamined++
            val probe = Probe()
            val fsm = machine(probe)
            val addr = "AA:BB:CC:02:00:%02x".format(n)
            fsm.peripheralOnIdWrite(addr, strangerClaim(0x33))
            val outcome = fsm.peripheralOnChallenge(addr, ByteArray(n) { 0x77 })
            if (outcome is BleChallengeStateMachine.ChallengeOutcome.Respond) nonceLensAccepted += n
        }

        println(
            "[LEAK] рассмотрено длин id: $idLensExamined, принято: $idLensAccepted; " +
                "рассмотрено длин nonce: $nonceLensExamined, принято: $nonceLensAccepted",
        )
        assertEquals("прометена вся ось длин id", sweep.count(), idLensExamined)
        assertEquals("прометена вся ось длин nonce", sweep.count(), nonceLensExamined)
        assertEquals(
            "единственное требование к id — ширина адреса",
            listOf(AddressWidth.BYTES),
            idLensAccepted,
        )
        assertEquals(
            "единственное требование к nonce — 32 байта",
            listOf(BleChallengeStateMachine.NONCE_LEN),
            nonceLensAccepted,
        )
    }

    /**
     * Содержимое заявленного адреса не рассматривается вовсе: пять несвязанных
     * значений нужной ширины, все пять проходят.
     */
    @Test
    fun claimedIdentityContentIsNeverExamined() {
        val claims = listOf(
            ByteArray(AddressWidth.BYTES) { 0x00 },
            ByteArray(AddressWidth.BYTES) { 0xFF.toByte() },
            ownAdvertisedId.copyOf(),
            ByteArray(AddressWidth.BYTES) { i -> (i * 7).toByte() },
            ByteArray(AddressWidth.BYTES) { i -> (255 - i * 3).toByte() },
        )
        var examined = 0
        var responded = 0
        for ((i, claim) in claims.withIndex()) {
            examined++
            val probe = Probe()
            val fsm = machine(probe)
            val addr = "AA:BB:CC:03:00:%02x".format(i)
            fsm.peripheralOnIdWrite(addr, claim)
            val outcome = fsm.peripheralOnChallenge(
                addr,
                ByteArray(BleChallengeStateMachine.NONCE_LEN) { 0x01 },
            )
            if (outcome is BleChallengeStateMachine.ChallengeOutcome.Respond) responded++
        }
        println(
            "[LEAK] заявленных адресов рассмотрено=$examined, прошло=$responded",
        )
        assertEquals("рассмотрены все", 5, examined)
        assertEquals("прошли все — содержимое не проверяется", 5, responded)
    }

    /**
     * Цена утечки: 64 байта одни и те же на трёх несвязанных соединениях с
     * разными транспортными адресами и разными nonce. Ротация RPA от такого
     * наблюдателя не спасает — он сшивает сессии по ключам, а не по адресу.
     */
    @Test
    fun sameSixtyFourBytesLeakAcrossThreeUnrelatedConnections() {
        val tails = mutableListOf<ByteArray>()
        var sessions = 0
        for (i in 0 until 3) {
            sessions++
            val probe = Probe()
            val fsm = machine(probe)
            val addr = "DE:AD:BE:EF:00:%02x".format(i)
            fsm.peripheralOnIdWrite(addr, strangerClaim(0x10 + i))
            val outcome = fsm.peripheralOnChallenge(
                addr,
                ByteArray(BleChallengeStateMachine.NONCE_LEN) { (0x80 + i).toByte() },
            )
            assertTrue(
                "сессия $i прошла (сегодняшнее поведение)",
                outcome is BleChallengeStateMachine.ChallengeOutcome.Respond,
            )
            val payload = (outcome as BleChallengeStateMachine.ChallengeOutcome.Respond).payload
            // Только фиксированная ключевая часть — хвостовой встречный
            // nonce (`SEC-BLE-SYMMETRIC-AUTH`) свежий на каждой сессии по
            // построению, включать его сюда сломало бы именно то, что этот
            // тест меряет (совпадение ДОЛГОЖИВУЩИХ ключей).
            tails += payload.copyOfRange(
                BleChallengeStateMachine.SIG_LEN,
                BleChallengeStateMachine.RESPONSE_LEN,
            )
        }
        val distinct = tails.map { it.toHexString() }.distinct()
        println(
            "[LEAK] сессий=$sessions, различных 64-байтовых хвостов=${distinct.size} " +
                "(${distinct.first()})",
        )
        assertEquals("прогнаны три сессии", 3, sessions)
        assertEquals("идентификатор один и тот же во всех трёх", 1, distinct.size)
    }

    /**
     * Вторая половина того же перехода — **перевернулась** фиксом
     * `SEC-BLE-SYMMETRIC-AUTH` (была отдельная строка бэклога, документ
     * анонсировал именно этот флип). ДО фикса: ответив на челлендж,
     * peripheral открывал постороннему ещё и путь данных, атрибутируя чанки
     * адресом, который тот сам назвал, — тот же корень, что у
     * `BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION-GATE-IS-FREE`
     * (историческое красное измерение до фикса — `BleServerDeviceMapEvictionTest`,
     * 5 из 5). Теперь ответ на челлендж (доказательство НАШЕЙ личности)
     * данных не открывает: нужен ещё `peripheralOnPeerProof` — central
     * обязан доказать владение заявленным id.
     */
    @Test
    fun strangerAlsoOpensTheDataPathUnderAClaimedAddressWasFixedBySymmetricAuth() {
        val probe = Probe()
        val fsm = machine(probe)
        val addr = "AA:BB:CC:04:00:01"
        val claim = strangerClaim(0xC3)

        val beforeId = fsm.peripheralOnDataChunk(addr)
        fsm.peripheralOnIdWrite(addr, claim)
        val beforeChallenge = fsm.peripheralOnDataChunk(addr)
        val challengeOutcome =
            fsm.peripheralOnChallenge(addr, ByteArray(BleChallengeStateMachine.NONCE_LEN) { 0x09 })
        val afterChallenge = fsm.peripheralOnDataChunk(addr)

        println(
            "[LEAK] решения по data-chunk: до id=${beforeId::class.simpleName}, " +
                "до челленджа=${beforeChallenge::class.simpleName}, " +
                "после ПЕРВОГО раунда=${afterChallenge::class.simpleName}",
        )
        assertTrue(
            "до write'а id — drop",
            beforeId is BleChallengeStateMachine.PeripheralIngestDecision.Drop,
        )
        assertTrue(
            "до челленджа — drop",
            beforeChallenge is BleChallengeStateMachine.PeripheralIngestDecision.Drop,
        )
        assertTrue(
            "challenge всё ещё принят — это доказывает НАШУ личность, не central'ову",
            challengeOutcome is BleChallengeStateMachine.ChallengeOutcome.Respond,
        )
        assertTrue(
            "после ПЕРВОГО раунда — drop (было Forward до фикса)",
            afterChallenge is BleChallengeStateMachine.PeripheralIngestDecision.Drop,
        )
        assertFalse(
            "FSM НЕ считает его Authed после одного раунда (было true до фикса)",
            fsm.peripheralIsAuthed(addr),
        )

        // Без встречного proof'а — дальнейшие чанки тоже drop, сколько ни присылай.
        val stillAfter = fsm.peripheralOnDataChunk(addr)
        assertTrue(stillAfter is BleChallengeStateMachine.PeripheralIngestDecision.Drop)
    }

    /**
     * Рука A (`BLE-IDENTITY-CHAR-WORLD-READABLE`, плечо (а)/(а')): [linkLabel]
     * держит слово только если `mint` реально чеканит РАЗНОЕ на РАЗНЫЙ
     * `deviceAddr`. `mint` здесь — САМА `::mintLinkLabel` (реальная прод-функция
     * `BleRadioManager.kt`, чистый Kotlin — `SecureRandom`, без FFI, поэтому
     * прямой вызов из JVM-теста безопасен), обёрнутая только счётчиком
     * вызовов. `ownId` ниже — не прод-значение (поле `BleRadioManager.ownId`
     * убрано вместе с фиксом), а СЕНТИНЕЛ старого до-фиксового поведения
     * (`{ ownId }`, константа): ассерт «ни одна метка не равна ownId» остаётся
     * содержательным именно как страж от регрессии к константе.
     */
    @Test
    fun linkLabelMintsFiftyDistinctLabelsNoneEqualToOwnId() {
        val n = 50
        val ownId = ByteArray(AddressWidth.BYTES) { 0x7A }
        var mintCalls = 0
        val cache = mutableMapOf<String, ByteArray>()
        val mint = {
            mintCalls++
            mintLinkLabel()
        }
        val labels = (0 until n).map { i ->
            linkLabel("AA:BB:CC:LABEL:00:%02x".format(i), mint, cache)
        }
        val distinct = labels.map { it.toHexString() }.distinct()
        val equalToOwn = labels.count { it.contentEquals(ownId) }
        println(
            "[LEAK-A] deviceAddr рассмотрено=$n, различных меток=${distinct.size}, " +
                "равных ownId=$equalToOwn, mint исполнен=$mintCalls",
        )
        assertEquals("mint исполнен на каждый новый deviceAddr", n, mintCalls)
        assertEquals("N различных deviceAddr дают N различных меток", n, distinct.size)
        assertEquals("ни одна метка не равна ownId", 0, equalToOwn)
        assertTrue(
            "ширина метки == AddressWidth.BYTES",
            labels.all { it.size == AddressWidth.BYTES },
        )
    }

    /**
     * Рука B (`BLE-IDENTITY-CHAR-WORLD-READABLE`, плечо (б)): инверсия
     * [strangerReachesRespondAndTakesBothOurPublicKeys] — N=50 соединений
     * обязаны дать 50 РАЗНЫХ 64-байтовых хвостов (`ed_pub‖x25519_pub`), а не
     * один и тот же долгоживущий.
     *
     * Не через общий `machine()` — та нарочно держит `ephemeralSign`
     * константным для остальных рук этого файла (см. её докблок). Здесь —
     * СВОЯ FSM с `ephemeralSign`, чеканящим РАЗНОЕ на каждый вызов
     * (`SecureRandom`, по одному экземпляру на вызов — реальная `ble_ephemeral_sign`
     * в проде делает то же самое своей стороной границы; звать саму FFI
     * отсюда нельзя — голый JVM-тест без нативной `.so`, см. докблок класса).
     * Тест проверяет СВОЙСТВО FSM (проводит на wire ровно то, что подсунуто,
     * без кеширования между вызовами), не рандомность самого Rust-генератора
     * — та проверена в `min-ffi/tests/sign_verify_roundtrip.rs`.
     */
    @Test
    fun ephemeralSignMintsFiftyDistinctTails() {
        val n = 50
        val tails = mutableListOf<ByteArray>()
        var signCalls = 0
        for (i in 0 until n) {
            val probe = Probe()
            val fsm = BleChallengeStateMachine(
                ephemeralSign = { nonce ->
                    probe.sign++
                    val ed = ByteArray(32)
                    val x = ByteArray(32)
                    java.security.SecureRandom().nextBytes(ed)
                    java.security.SecureRandom().nextBytes(x)
                    BleEphemeralSignature(
                        edPub = ed,
                        x25519Pub = x,
                        sig = ByteArray(BleChallengeStateMachine.SIG_LEN) { j ->
                            (nonce[j % nonce.size] + j).toByte()
                        },
                    )
                },
                verifyCallback = { _, _, _, _ ->
                    probe.verify++
                    true
                },
            )
            val addr = "DE:AD:BE:EF:01:%02x".format(i)
            fsm.peripheralOnIdWrite(addr, strangerClaim(0x20 + i))
            val outcome = fsm.peripheralOnChallenge(
                addr,
                ByteArray(BleChallengeStateMachine.NONCE_LEN) { (i and 0xFF).toByte() },
            )
            check(outcome is BleChallengeStateMachine.ChallengeOutcome.Respond) {
                "предусловие сцены: challenge принят, получено $outcome"
            }
            signCalls += probe.sign
            val payload = outcome.payload
            tails += payload.copyOfRange(
                BleChallengeStateMachine.SIG_LEN,
                BleChallengeStateMachine.RESPONSE_LEN,
            )
        }
        val distinct = tails.map { it.toHexString() }.distinct()
        val equalToOwnLongLived = tails.count {
            it.copyOfRange(0, 32).contentEquals(ownEdPub) &&
                it.copyOfRange(32, 64).contentEquals(ownXPub)
        }
        println(
            "[LEAK-B] соединений=$n, различных хвостов=${distinct.size}, " +
                "равных долгоживущим ключам=$equalToOwnLongLived, probe.sign=$signCalls",
        )
        assertEquals("probe.sign исполнен по разу на соединение", n, signCalls)
        assertEquals("N=$n соединений дают N различных 64-байтовых хвостов", n, distinct.size)
        assertEquals("ни один хвост не равен долгоживущим ключам узла", 0, equalToOwnLongLived)
    }

    private fun ByteArray.toHexString(): String = joinToString("") { "%02x".format(it) }
}
