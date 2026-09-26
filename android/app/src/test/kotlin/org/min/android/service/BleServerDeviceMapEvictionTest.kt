// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import java.util.concurrent.ConcurrentHashMap
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Ignore
import org.junit.Test
import org.min.android.AddressWidth
import uniffi.min_ffi.BleEphemeralSignature

/**
 * `BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION-GATE-IS-FREE` — **ЗАМЕР
 * `UNCONFIRMED`-половины, НЕ одобрение.**
 *
 * ⚠️ Замер ниже сделан ДО фикса `SEC-BLE-SYMMETRIC-AUTH` (5 из 5 линков
 * атакующего вытесняли запись настоящего пира, рамка HEAD `099252a`). Сам файл
 * зовёт ЖИВОЙ `BleChallengeStateMachine` через `peripheralOnChallenge`, а
 * не замороженную копию, поэтому первый тест ниже проверяет ОДИН раунд —
 * контракт, который фикс этого же коммита упразднил (регистрация теперь
 * ждёт `peripheralOnPeerProof`, второй раунд). Оставлять его исполняемым
 * и красным нельзя (гейт релиза), а переписывать под новый контракт значило
 * дублировать тогдашний замер ТОЙ ЖЕ сцены ПОСЛЕ фикса в `BleSymmetricAuthTest`
 * (реальный binding-оракул: VERIFIED/MISMATCH по настоящим ключам, не общий
 * permissive пропуск). Тот замер снят вместе с оракулом — см. последний абзац.
 * `@Ignore` — честнее удаления без разрешения: число снято и записано
 * здесь же (5 из 5 — в первом абзаце и в причине `@Ignore`), тест это не
 * прячет, а прямо называет.
 *
 * Прежняя запись сняла числами только то, что гейт «после auth» на
 * `BleRadioManager.kt` проходит кто угодно (`BleIdentityLeakTest`, 5 из 5
 * произвольных заявленных id доводят peripheral-FSM до `Authed`). Вторая
 * половина — «а `serverDeviceById` от этого реально вытесняется» — была
 * снята чтением, не прибором. Здесь она замеряется: сцена ниже сначала
 * доводит НАСТОЯЩЕГО пира до `Authed` на его линке и регистрирует его
 * (ровно то, что делает `BleRadioManager` на `AUTH_CHALLENGE`-ветке, только
 * через вынесенную [registerAuthedServerPeer] — сам `put` GATT-стэка не
 * тянет, а сегодняшний вызывающий код проверяем только чтением). Затем
 * атакующий на ДРУГОМ соединении заявляет ТОТ ЖЕ identity-hash, проходит
 * ТОТ ЖЕ challenge/response (не зная ни одного секрета настоящего пира —
 * `verifyCallback` в тесте намеренно пропускает всех, как это де-факто и
 * делает сегодняшний одноплечий FSM), и его `put` молча вытесняет запись
 * настоящего пира.
 *
 * **Класс тот же, что у `SEC-BLE-SYMMETRIC-AUTH`** (см. докблок
 * [BleChallengeStateMachine]): у обеих записей общий корень — переход в
 * `Authed` на peripheral-плече не спрашивает о собеседнике ничего.
 *
 * Замер сделан ДО фикса `SEC-BLE-SYMMETRIC-AUTH` в этом же файле.
 * `BLE-IDENTITY-CHAR-WORLD-READABLE` затем убрал сам binding-оракул
 * (`bindingCallback`/`BleIdentityBinding`) — вопрос «MISMATCH вместо второй
 * регистрации» больше не имеет смысла: пара одноразовая, сверять адрес не
 * с чем по построению. Актуальный тест того же класса (симметрия обоих
 * раундов) — `BleSymmetricAuthTest`.
 *
 * Поэтому 2026-09-08 из `BleSymmetricAuthTest` удалён прежний после-фиксовый
 * замер этой сцены, `symmetricAuthClosesTheEvictionForAKnownPeer`: он
 * проверял, что MISMATCH останавливает атакующего с чужим id, а сверять id
 * стало не с чем. Сцена этого файла тоже больше не описывает продакшн: та же
 * задача перестала ключевать `serverDeviceById` заявленным id. RX-ветка
 * `BleRadioManager` содержимое первого write не читает, а ключом берёт метку,
 * которую peripheral сам чеканит на `device.address`
 * (`linkLabel(device.address, ::mintLinkLabel, serverLabelByAddr)`), — заявлять
 * чужой id не во что. Что разные соединения получают разные ключи и `put`
 * второго не вытесняет запись первого, замеряет
 * [aSecondLinkGetsItsOwnLabelKeyAndEvictsNothing] (с контрфактной рукой,
 * ключующей все линки одним id). Вытеснить запись другого пира можно только
 * с тем же `device.address`, пока его метка лежит в `serverLabelByAddr`
 * (при отключении она удаляется). Что `BleRadioManager` проводит хелперы
 * именно так, прочитано в коде, прибором не снято — `UNCONFIRMED`.
 */
class BleServerDeviceMapEvictionTest {

    private val realPeerId = ByteArray(AddressWidth.BYTES) { 0x11 }
    private val realPeerHex = realPeerId.bleIdHex()

    /**
     * FSM, воспроизводящая СЕГОДНЯШНЕЕ (до-фиксовое) поведение: verify
     * пропускает любого — ровно то, что измерил `BleIdentityLeakTest` для
     * одного заявленного id; здесь используется дважды на двух связях.
     */
    private fun permissiveFsm(): BleChallengeStateMachine =
        BleChallengeStateMachine(
            ephemeralSign = { _ ->
                BleEphemeralSignature(
                    edPub = ByteArray(32) { 0x44 },
                    x25519Pub = ByteArray(32) { 0x55 },
                    sig = ByteArray(BleChallengeStateMachine.SIG_LEN) { 0xAA.toByte() },
                )
            },
            verifyCallback = { _, _, _, _ -> true },
        )

    private fun reachPeripheralAuthed(
        auth: BleChallengeStateMachine,
        deviceAddr: String,
        claimedId: ByteArray,
    ): Boolean {
        auth.peripheralOnIdWrite(deviceAddr, claimedId)
        val outcome = auth.peripheralOnChallenge(
            deviceAddr,
            ByteArray(BleChallengeStateMachine.NONCE_LEN) { 0x77 },
        )
        return outcome is BleChallengeStateMachine.ChallengeOutcome.Respond &&
            auth.peripheralIsAuthed(deviceAddr)
    }

    /**
     * Головной замер. Печатает числа на каждом шаге: сколько записей в
     * карте, что вернул `put`, что осталось под ключом настоящего пира.
     *
     * ДО фикса: `reachPeripheralAuthed` (один раунд) реально доводил обе
     * стороны до `Authed` — числа записаны утверждениями теста ниже (`put`
     * вернул запись настоящего пира, в карте одна запись), итог по линкам
     * атакующего — в причине `@Ignore`. ПОСЛЕ фикса того же
     * коммита `peripheralOnChallenge` больше не переводит FSM в `Authed`
     * (нужен второй раунд, `peripheralOnPeerProof`) — `realReached` из
     * предусловия «настоящий пир Authed» стал `false`, и живой прогон этого теста
     * красен структурно, не по регрессии. `@Ignore`, не переписываю под
     * новый контракт: сцена ключует карту заявленным id, а продакшн так
     * больше не ключует (см. шапку). Что любой заявленный id проходит оба
     * раунда FSM, меряет
     * `BleSymmetricAuthTest.symmetricAuthStillAdmitsUnknownPeerWithSameRightsAsCentral`;
     * текущую ключёвку карты — [aSecondLinkGetsItsOwnLabelKeyAndEvictsNothing];
     * голую механику `put` под одним ключом —
     * [evictionSucceedsForEveryAttackerLinkExamined].
     */
    @Ignore(
        "До-фиксовый сценарий: peripheralOnChallenge больше не ведёт к " +
            "Authed за один раунд (SEC-BLE-SYMMETRIC-AUTH). Числа этого " +
            "замера: вытеснение на 5 из 5 линков атакующего. После-фиксовая версия " +
            "той же сцены удалена 2026-09-08 вместе с binding-оракулом " +
            "(BLE-IDENTITY-CHAR-WORLD-READABLE) — см. шапку файла.",
    )
    @Test
    fun aStrangerClaimingAKnownPeersIdEvictsItsRoutingEntry() {
        val serverDeviceById = ConcurrentHashMap<String, String>()

        // Шаг 1: настоящий пир доходит до Authed на своём линке и
        // регистрируется — ровно то, что AUTH_CHALLENGE-ветка делает сегодня.
        val realAuth = permissiveFsm()
        val realLink = "AA:BB:CC:00:00:01"
        val realReached = reachPeripheralAuthed(realAuth, realLink, realPeerId)
        val evictedByReal = registerAuthedServerPeer(realPeerHex, "device-of-the-real-peer", serverDeviceById)

        println(
            "[EVICT] шаг1: real дошёл до Authed=$realReached, put вернул(было пусто)=$evictedByReal, " +
                "карта=${serverDeviceById.toMap()}",
        )
        assertTrue("предусловие: настоящий пир Authed", realReached)
        assertNull("предусловие: карта была пуста", evictedByReal)
        assertEquals("device-of-the-real-peer", serverDeviceById[realPeerHex])

        // Шаг 2: атакующий на ДРУГОМ линке заявляет ТОТ ЖЕ id. Не знает ни
        // одного секрета настоящего пира — ключи `ownPubKeys` в `permissiveFsm`
        // общие для обеих FSM-инстанций теста нарочно (сегодняшний код не
        // спрашивает, совпадают ли они с настоящими).
        val attackerAuth = permissiveFsm()
        val attackerLink = "AA:BB:CC:00:00:99"
        val attackerReached = reachPeripheralAuthed(attackerAuth, attackerLink, realPeerId)
        assertTrue(
            "атакующий тоже доходит до Authed — тот же гейт, что мерил BleIdentityLeakTest",
            attackerReached,
        )

        val evictedByAttacker =
            registerAuthedServerPeer(realPeerHex, "device-of-the-attacker", serverDeviceById)

        println(
            "[EVICT] шаг2: attacker дошёл до Authed=$attackerReached, put вытеснил=$evictedByAttacker, " +
                "карта после=${serverDeviceById.toMap()}",
        )

        // Справка об исполнении: put реально ИСПОЛНИЛ вытеснение, а не
        // "не упал" — вернувшееся значение и есть переход.
        assertEquals(
            "put вернул СНЕСЁННУЮ запись настоящего пира — переход исполнен, не просто не упал",
            "device-of-the-real-peer",
            evictedByAttacker,
        )
        assertEquals(
            "под ключом настоящего пира теперь устройство атакующего",
            "device-of-the-attacker",
            serverDeviceById[realPeerHex],
        )
        assertEquals("карта не растёт — один ключ, одна запись", 1, serverDeviceById.size)
    }

    /**
     * Тот же переход, но считает ОБА исхода на 5 разных заявленных
     * MAC-линков атакующего — мощность замера, а не один анекдот.
     *
     * ⚠️ Остаётся зелёным и ПОСЛЕ фикса `SEC-BLE-SYMMETRIC-AUTH` — но не
     * потому, что дыра ещё жива. Тест зовёт `registerAuthedServerPeer`
     * БЕЗУСЛОВНО (не гейтит его результатом `reachPeripheralAuthed`),
     * то есть меряет голую механику самого `put` (она не менялась и не
     * должна), а не текущую достижимость этого вызова с продовым кодом.
     * Текущая достижимость с реальным FSM-гейтом — предыдущий тест выше
     * (`@Ignore`) и `BleSymmetricAuthTest`. Читать «5 из 5» здесь как
     * «put вытесняет, если его вызвать», а не как «дыра открыта». Ключ
     * чужой записи с другого соединения в продакшне не получить: ключ —
     * метка соединения, а не заявленный id (шапка файла). Разные ключи на
     * разных линках на уровне хелперов меряет
     * [aSecondLinkGetsItsOwnLabelKeyAndEvictsNothing]; проводка в
     * `BleRadioManager` прочитана, не замерена — `UNCONFIRMED`.
     */
    @Test
    fun evictionSucceedsForEveryAttackerLinkExamined() {
        val serverDeviceById = ConcurrentHashMap<String, String>()
        val realAuth = permissiveFsm()
        reachPeripheralAuthed(realAuth, "AA:BB:CC:01:00:00", realPeerId)
        registerAuthedServerPeer(realPeerHex, "device-of-the-real-peer", serverDeviceById)

        var examined = 0
        var evicted = 0
        for (i in 0 until 5) {
            examined++
            val attackerAuth = permissiveFsm()
            val link = "AA:BB:CC:02:00:%02x".format(i)
            reachPeripheralAuthed(attackerAuth, link, realPeerId)
            val prevOwner = registerAuthedServerPeer(realPeerHex, "device-$i", serverDeviceById)
            if (prevOwner != null) evicted++
            // Восстановить настоящего пира между попытками, чтобы каждая
            // атака стартовала с одной и той же сцены (не накапливать эффект).
            registerAuthedServerPeer(realPeerHex, "device-of-the-real-peer", serverDeviceById)
        }
        println("[EVICT] линков атакующего рассмотрено=$examined, вытеснений=$evicted")
        assertEquals("рассмотрены все 5", 5, examined)
        assertEquals("вытеснение сработало на каждом", 5, evicted)
    }

    /**
     * Current keying of `serverDeviceById`, measured on the two helpers the
     * peripheral RX branch of `BleRadioManager` wires together: the key is
     * the hex of a label the peripheral mints for itself per `device.address`
     * ([linkLabel] + [mintLinkLabel]), not an id the remote side writes.
     *
     * Production arm: the real link and five attacker links each get their own
     * key, so no registration displaces another; the same address maps back to
     * the same key (the label cache), which is the only way to land on an
     * existing key. Counterfactual arm: every link keyed by one id, as the RX
     * branch did with the written id until `BLE-IDENTITY-CHAR-WORLD-READABLE`;
     * it must evict on every attacker link, otherwise the zero above only
     * means the instrument cannot see eviction.
     */
    @Test
    fun aSecondLinkGetsItsOwnLabelKeyAndEvictsNothing() {
        val realLink = "AA:BB:CC:01:00:00"
        val attackerLinks = (0 until 5).map { "AA:BB:CC:02:00:%02x".format(it) }

        val labels = ConcurrentHashMap<String, ByteArray>()
        val serverDeviceById = ConcurrentHashMap<String, String>()
        val realKey = linkLabel(realLink, ::mintLinkLabel, labels).bleIdHex()
        assertNull(registerAuthedServerPeer(realKey, "device-of-the-real-peer", serverDeviceById))
        var examined = 0
        var evicted = 0
        for (link in attackerLinks) {
            examined++
            val key = linkLabel(link, ::mintLinkLabel, labels).bleIdHex()
            if (registerAuthedServerPeer(key, "device-$link", serverDeviceById) != null) evicted++
        }
        println(
            "[EVICT-LABEL] production: links examined=$examined, evictions=$evicted, " +
                "map size=${serverDeviceById.size}",
        )
        assertEquals("all attacker links examined", attackerLinks.size, examined)
        assertEquals("no attacker link displaced an entry", 0, evicted)
        assertEquals("real peer's entry in place", "device-of-the-real-peer", serverDeviceById[realKey])
        assertEquals("one entry per link", 1 + attackerLinks.size, serverDeviceById.size)
        assertEquals(
            "same address maps to the same key",
            realKey,
            linkLabel(realLink, ::mintLinkLabel, labels).bleIdHex(),
        )

        val oneIdForAll = { realPeerId }
        val cfLabels = ConcurrentHashMap<String, ByteArray>()
        val cfServerDeviceById = ConcurrentHashMap<String, String>()
        val cfRealKey = linkLabel(realLink, oneIdForAll, cfLabels).bleIdHex()
        assertNull(registerAuthedServerPeer(cfRealKey, "device-of-the-real-peer", cfServerDeviceById))
        var cfEvicted = 0
        for (link in attackerLinks) {
            val key = linkLabel(link, oneIdForAll, cfLabels).bleIdHex()
            if (registerAuthedServerPeer(key, "device-$link", cfServerDeviceById) != null) cfEvicted++
        }
        println(
            "[EVICT-LABEL] counterfactual (one id for all links): evictions=$cfEvicted, " +
                "map size=${cfServerDeviceById.size}",
        )
        assertEquals("counterfactual evicts on every attacker link", attackerLinks.size, cfEvicted)
        assertEquals("counterfactual keeps a single entry", 1, cfServerDeviceById.size)
    }
}
