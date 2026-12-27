// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import java.util.concurrent.ConcurrentHashMap
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.identity.AddressWidth
import uniffi.min_ffi.BleEphemeralSignature

/**
 * Red-green hands for the BLE radio decisions, extracted from the
 * Android callbacks for the sake of testing (`attReadSlice` — the same technique).
 *
 * Each hand is named after the backlog line it guards, and each one is
 * checked by a counterfactual: the extracted body was temporarily reverted to the
 * pre-fix predicate, the hand went red, the fix restored, and it went green. What was
 * was substituted is stated in the hand's doc block.
 *
 * Everything here is plain JVM: [BleChallengeStateMachine] pulls in no Android stack,
 * the maps are stand-ins with `ConcurrentHashMap`, and the device is a string
 * (the functions are generic over its type for exactly this reason).
 */
class BleRadioDecisionsTest {

    private val addr = "AA:BB:CC:DD:EE:01"
    private val otherAddr = "AA:BB:CC:DD:EE:02"
    private val peerId = ByteArray(AddressWidth.BYTES) { 0x11.toByte() }
    private val peerHex = peerId.bleIdHex()

    /** FSM with deterministic keys; foreign signatures are considered valid. */
    private fun fsm(): BleChallengeStateMachine =
        BleChallengeStateMachine(
            ephemeralSign = { _ ->
                BleEphemeralSignature(
                    edPub = ByteArray(32) { 0x44.toByte() },
                    x25519Pub = ByteArray(32) { 0x55.toByte() },
                    sig = ByteArray(BleChallengeStateMachine.SIG_LEN) { 0x33.toByte() },
                )
            },
            verifyCallback = { _, _, _, _ -> true },
            rng = { ByteArray(BleChallengeStateMachine.NONCE_LEN) { 0x66.toByte() } },
        )

    /**
     * Brings the peripheral arm of the FSM to `Authed` at this address — both rounds of
     * `SEC-BLE-SYMMETRIC-AUTH`: challenge/response (we prove OURSELVES) and
     * peer-proof (the central proves ITSELF to us). `fsm()` accepts any
     * signature/binding, so the proof here is any 128 bytes of the required length.
     */
    private fun authPeripheral(auth: BleChallengeStateMachine, address: String, id: ByteArray) {
        auth.peripheralOnIdWrite(address, id)
        val outcome = auth.peripheralOnChallenge(
            address,
            ByteArray(BleChallengeStateMachine.NONCE_LEN) { 0x77.toByte() },
        )
        assertTrue(
            "probe precondition: challenge accepted",
            outcome is BleChallengeStateMachine.ChallengeOutcome.Respond,
        )
        assertFalse(
            "probe precondition: still not Authed after the first round (SEC-BLE-SYMMETRIC-AUTH)",
            auth.peripheralIsAuthed(address),
        )
        val peerProofResult = auth.peripheralOnPeerProof(
            address,
            ByteArray(BleChallengeStateMachine.RESPONSE_LEN) { 0x99.toByte() },
        )
        assertTrue(
            "probe precondition: peer proof accepted",
            peerProofResult is BleChallengeStateMachine.AuthResult.Ok,
        )
        assertTrue("probe precondition: peripheral reached Authed", auth.peripheralIsAuthed(address))
    }

    /** Brings the central arm of the FSM to `Authed` at this address. */
    private fun authCentral(auth: BleChallengeStateMachine, address: String, idHex: String) {
        auth.centralOnIdentityClaimed(address, idHex)
        val response = ByteArray(BleChallengeStateMachine.COMBINED_RESPONSE_LEN) { 0x88.toByte() }
        val result = auth.centralOnResponse(address, response)
        assertTrue(
            "probe precondition: central accepted the response",
            result is BleChallengeStateMachine.AuthResult.Ok,
        )
        assertTrue("probe precondition: central reached Authed", auth.centralIsAuthed(address))
    }

    // ---- BLE-EGRESS-NO-AUTH-GATE ----

    /**
     * Counterfactual: the body of [egressToSubscribedCentralAllowed] was returned to the
     * pre-fix `subscribed` — the hand went red exactly on the first assertion
     * (subscribed, not authenticated ⇒ it was sent earlier).
     */
    @Test
    fun cccd_subscription_alone_does_not_open_egress_to_a_central() {
        val auth = fsm()
        // The neighbour subscribed to TX and named its id — but there was no challenge yet.
        auth.peripheralOnIdWrite(addr, peerId)
        assertFalse(
            "a subscription without auth must not open delivery",
            egressToSubscribedCentralAllowed(auth, addr, subscribed = true),
        )

        val authed = fsm()
        authPeripheral(authed, addr, peerId)
        assertTrue(
            "after auth, delivery is open",
            egressToSubscribedCentralAllowed(authed, addr, subscribed = true),
        )
        assertFalse(
            "without a subscription there is nowhere to deliver",
            egressToSubscribedCentralAllowed(authed, addr, subscribed = false),
        )
    }

    /**
     * Counterfactual: the body of [egressToLinkedPeripheralAllowed] was returned to the
     * pre-fix `true` (the central arm's pump asked nothing) — the hand
     * went red on the first assertion.
     */
    @Test
    fun a_dialed_link_does_not_open_egress_before_the_peer_proved_its_key() {
        val auth = fsm()
        auth.centralOnIdentityClaimed(addr, peerHex)
        assertFalse(
            "link exists, no proof",
            egressToLinkedPeripheralAllowed(auth, addr),
        )

        authCentral(auth, addr, peerHex)
        assertTrue("after auth, delivery is open", egressToLinkedPeripheralAllowed(auth, addr))
        assertFalse(
            "another address does not inherit the authorization",
            egressToLinkedPeripheralAllowed(auth, otherAddr),
        )
    }

    // ---- BLE-UNBOUNDED-CONCURRENT-DIAL ----

    /**
     * Counterfactual: the body of [shouldDialPeer] was returned to the pre-fix
     * `!alreadyConnected` (there was no cap) — the hand went red on the assertion about
     * `activeLinks == maxLinks`.
     */
    @Test
    fun dialing_stops_at_the_link_cap() {
        assertTrue(shouldDialPeer(alreadyConnected = false, activeLinks = 0, maxLinks = 4))
        assertTrue(shouldDialPeer(alreadyConnected = false, activeLinks = 3, maxLinks = 4))
        assertFalse(
            "at the ceiling, a new connect is not opened",
            shouldDialPeer(alreadyConnected = false, activeLinks = 4, maxLinks = 4),
        )
        assertFalse(
            "beyond the ceiling too",
            shouldDialPeer(alreadyConnected = false, activeLinks = 9, maxLinks = 4),
        )
        assertFalse(
            "an already connected peer is not counted again, even at the ceiling",
            shouldDialPeer(alreadyConnected = true, activeLinks = 0, maxLinks = 4),
        )
    }

    /** The production cap — not a test literal: the value is taken from the code. */
    @Test
    fun the_shipped_cap_is_positive_and_bounded() {
        assertTrue(BleRadioManager.MAX_CENTRAL_LINKS in 1..7)
    }

    // ---- BLE-PREPARED-WRITE-UNHANDLED ----

    /**
     * Counterfactual: [preparedWriteDisposition] returned `PROCESS` for any input
     * (the pre-fix behaviour — the prepared fragment executed immediately as an
     * ordinary write) — the hand went red on the first assertion.
     */
    @Test
    fun a_prepared_write_fragment_never_reaches_the_protocol() {
        assertEquals(
            BleWriteDisposition.REJECT_UNSUPPORTED,
            preparedWriteDisposition(preparedWrite = true),
        )
        assertEquals(
            BleWriteDisposition.PROCESS,
            preparedWriteDisposition(preparedWrite = false),
        )
    }

    // ---- BLE-IDENTITY-CHAR-MTU ----

    /**
     * Counterfactual: the body of [mtuFailureDisposition] returned `PROCEED`
     * unconditionally (the pre-fix behaviour — `onMtuChanged` fell into
     * `discoverServices()` regardless of the outcome) — the hand went red on the first
     * assertion.
     */
    @Test
    fun a_doomed_mtu_after_failed_negotiation_disconnects_instead_of_probing() {
        assertEquals(
            "22 B in the READ response do not carry the 24-byte address, so there is nothing to continue",
            MtuFailureDisposition.DISCONNECT,
            mtuFailureDisposition(mtu = 23, idLen = 24),
        )
        assertEquals(
            "MTU has headroom, continue as usual",
            MtuFailureDisposition.PROCEED,
            mtuFailureDisposition(mtu = 185, idLen = 24),
        )
    }

    /** Boundary: `maxReadPayload(mtu) == idLen` — it fits exactly, and still not DISCONNECT. */
    @Test
    fun mtu_failure_disposition_flips_exactly_where_the_payload_stops_fitting() {
        assertEquals(
            "mtu=24 -> payload=23 < idLen=24, it will still be truncated",
            MtuFailureDisposition.DISCONNECT,
            mtuFailureDisposition(mtu = 24, idLen = 24),
        )
        assertEquals(
            "mtu=25 -> payload=24 == idLen=24, fits exactly",
            MtuFailureDisposition.PROCEED,
            mtuFailureDisposition(mtu = 25, idLen = 24),
        )
    }

    /** Today's production constants really reach DISCONNECT, not a hypothetical input. */
    @Test
    fun the_shipped_default_mtu_is_doomed_for_the_shipped_address_width() {
        assertEquals(
            MtuFailureDisposition.DISCONNECT,
            mtuFailureDisposition(BleRadioManager.MIN_MTU, BleRadioManager.ID_LEN),
        )
    }

    // ---- BLE-PEER-DISCONNECT-UNAUTHENTICATED / -SERVER-DEVICE-MAP-CROSS-PEER-EVICTION / -MTU-MAPS-NEVER-EVICTED ----

    private class ServerMaps {
        val peerByAddr = ConcurrentHashMap<String, ByteArray>()
        val subscribed = ConcurrentHashMap<String, Boolean>()
        val authRespSubscribed = ConcurrentHashMap<String, Boolean>()
        val mtu = ConcurrentHashMap<String, Int>()
        val deviceById = ConcurrentHashMap<String, String>()
    }

    private fun serverCleanup(
        auth: BleChallengeStateMachine,
        maps: ServerMaps,
        address: String,
        device: String,
    ): ByteArray? = serverDisconnectCleanup(
        address,
        device,
        auth,
        maps.peerByAddr,
        maps.subscribed,
        maps.authRespSubscribed,
        maps.mtu,
        maps.deviceById,
    )

    /**
     * Counterfactual: the notification condition was returned to the pre-fix
     * `peer != null` — the hand went red on the assertion about `null`.
     */
    @Test
    fun an_unauthenticated_peer_cannot_announce_a_disconnect_for_the_id_it_claimed() {
        val auth = fsm()
        val maps = ServerMaps()
        // The neighbour sent only a 24-byte id-write — there was no challenge.
        auth.peripheralOnIdWrite(addr, peerId)
        maps.peerByAddr[addr] = peerId
        maps.subscribed[addr] = true
        maps.mtu[addr] = 247
        maps.deviceById[peerHex] = "device-of-the-real-peer"

        val notify = serverCleanup(auth, maps, addr, "device-of-the-impostor")

        assertNull("nothing to report to the core about such a disconnect", notify)
        assertEquals(
            "the foreign routing entry survived",
            "device-of-the-real-peer",
            maps.deviceById[peerHex],
        )
    }

    /**
     * Counterfactual: `serverDeviceById.remove(key, value)` was returned to the
     * single-argument `remove(key)` — the hand went red on the assertion about
     * the surviving entry of the real peer.
     */
    @Test
    fun a_disconnect_evicts_only_its_own_routing_entry() {
        val auth = fsm()
        val maps = ServerMaps()
        authPeripheral(auth, addr, peerId)
        maps.peerByAddr[addr] = peerId
        // The real peer with the same id lives on another connection.
        maps.deviceById[peerHex] = "device-of-the-real-peer"

        val notify = serverCleanup(auth, maps, addr, "device-of-the-impostor")

        assertArrayEquals("authenticated peer disconnected, reporting it to the core", peerId, notify)
        assertEquals(
            "a foreign pair would have been removed",
            "device-of-the-real-peer",
            maps.deviceById[peerHex],
        )

        // And its own pair goes away.
        val own = ServerMaps()
        val ownAuth = fsm()
        authPeripheral(ownAuth, addr, peerId)
        own.peerByAddr[addr] = peerId
        own.deviceById[peerHex] = "own-device"
        assertArrayEquals(peerId, serverCleanup(ownAuth, own, addr, "own-device"))
        assertNull("own pair removed", own.deviceById[peerHex])
    }

    /**
     * Counterfactual: the line `serverMtu.remove(deviceAddr)` was removed from
     * [serverDisconnectCleanup] (the pre-fix state — `remove` was on no path) — the hand
     * went red on the assertion about the empty map.
     */
    @Test
    fun server_mtu_map_does_not_grow_with_rotating_addresses() {
        val auth = fsm()
        val maps = ServerMaps()
        // The same phone under three RPAs in a row.
        listOf("11:11:11:11:11:11", "22:22:22:22:22:22", "33:33:33:33:33:33").forEach { rpa ->
            auth.peripheralOnIdWrite(rpa, peerId)
            maps.peerByAddr[rpa] = peerId
            maps.subscribed[rpa] = true
            maps.authRespSubscribed[rpa] = true
            maps.mtu[rpa] = 185
            serverCleanup(auth, maps, rpa, "device-$rpa")
        }
        assertTrue("MTU map is empty after disconnects: ${maps.mtu}", maps.mtu.isEmpty())
        assertTrue(maps.subscribed.isEmpty())
        assertTrue(maps.authRespSubscribed.isEmpty())
        assertTrue(maps.peerByAddr.isEmpty())
    }

    /**
     * The central arm of the same map. Counterfactual: the line
     * `pendingMtu.remove(deviceAddr)` was removed from
     * [centralDisconnectCleanup] — the hand went red on the assertion about the empty map.
     */
    @Test
    fun pending_mtu_map_does_not_grow_with_rotating_addresses() {
        val auth = fsm()
        val dialing = ConcurrentHashMap<String, Boolean>()
        val nonces = ConcurrentHashMap<String, ByteArray>()
        val peerIds = ConcurrentHashMap<String, ByteArray>()
        val pendingMtu = ConcurrentHashMap<String, Int>()
        val gatts = ConcurrentHashMap<String, String>()

        listOf("11:11:11:11:11:11", "22:22:22:22:22:22", "33:33:33:33:33:33").forEach { rpa ->
            dialing[rpa] = true
            nonces[rpa] = ByteArray(BleChallengeStateMachine.NONCE_LEN)
            peerIds[rpa] = peerId
            pendingMtu[rpa] = 247
            centralDisconnectCleanup(rpa, "gatt-$rpa", auth, dialing, nonces, peerIds, pendingMtu, gatts)
        }
        assertTrue("pendingMtu is empty after disconnects: $pendingMtu", pendingMtu.isEmpty())
        assertTrue(dialing.isEmpty())
        assertTrue(nonces.isEmpty())
        assertTrue(peerIds.isEmpty())
    }

    /**
     * The central arm of `BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION`: the connection map
     * loses an entry only together with its `gatt`.
     */
    @Test
    fun central_disconnect_evicts_only_its_own_gatt() {
        val auth = fsm()
        authCentral(auth, addr, peerHex)
        val gatts = ConcurrentHashMap<String, String>()
        gatts[peerHex] = "gatt-of-the-live-link"

        val hex = centralDisconnectCleanup(
            addr,
            "gatt-of-the-dead-link",
            auth,
            ConcurrentHashMap(),
            ConcurrentHashMap(),
            ConcurrentHashMap(),
            ConcurrentHashMap(),
            gatts,
        )

        // TASK-277: the dead link never held the slot, so the live peer is not reported down.
        assertNull(hex)
        assertEquals("live link not removed", "gatt-of-the-live-link", gatts[peerHex])
        assertFalse("connection state forgotten", auth.centralIsAuthed(addr))
    }

    /** The holder of the slot reports its peer down when it goes. */
    @Test
    fun central_disconnect_of_the_holder_reports_its_peer() {
        val auth = fsm()
        authCentral(auth, addr, peerHex)
        val gatts = ConcurrentHashMap<String, String>()
        gatts[peerHex] = "gatt"
        val hex = centralDisconnectCleanup(
            addr,
            "gatt",
            auth,
            ConcurrentHashMap(),
            ConcurrentHashMap(),
            ConcurrentHashMap(),
            ConcurrentHashMap(),
            gatts,
        )
        assertEquals(peerHex, hex)
        assertTrue(gatts.isEmpty())
    }

    /**
     * TASK-277: two centrals present one label (the second overheard it); the
     * first GATT keeps the slot.
     */
    @Test
    fun a_second_central_with_the_same_label_does_not_displace_the_first() {
        val gatts = ConcurrentHashMap<String, String>()
        assertTrue(claimCentralLabel(gatts, emptyMap(), peerHex, "gatt-first"))
        assertFalse(claimCentralLabel(gatts, emptyMap(), peerHex, "gatt-second"))
        assertEquals("gatt-first", gatts[peerHex])
        assertTrue("the holder re-claims its own slot", claimCentralLabel(gatts, emptyMap(), peerHex, "gatt-first"))
    }

    /**
     * TASK-493 (Android twin of TASK-488): the label our GATT server minted for a
     * connected central is read in the clear, so a device nearby can present it on its
     * own IDENTITY. Our central must not take a slot under it: one label, one
     * connection, so `blePeerDisconnected` names only the link that ends.
     */
    @Test
    fun aCentralLinkCannotTakeALabelOurGattServerMinted() {
        val gatts = ConcurrentHashMap<String, String>()
        val minted = ByteArray(AddressWidth.BYTES) { 0x5A }
        val serverLabels = mapOf(addr to minted)
        assertFalse(claimCentralLabel(gatts, serverLabels, minted.bleIdHex(), "gatt-impostor"))
        assertTrue("the refused label takes no slot", gatts.isEmpty())
        assertTrue(
            "control: a label our server did not mint is claimed",
            claimCentralLabel(gatts, serverLabels, peerHex, "gatt-honest"),
        )
    }

    /**
     * TASK-494: four links that passed the handshake and then stay silent fill the
     * cap; once they have been quiet longer than an honest neighbour ever is, the
     * quietest gives way and a new peer is dialed. Before that, and while a link
     * carries data, nothing is cut.
     */
    @Test
    fun idleAuthedLinksDoNotStarveANewPeer() {
        val quiet = BleRadioManager.HELD_LINK_QUIET_MS
        val max = BleRadioManager.MAX_CENTRAL_LINKS
        val t0 = 1_000L
        val links = (1..max).associate { "silent$it" to t0 + it }.toMutableMap()
        assertFalse("scene: the cap is full", shouldDialPeer(false, links.size, max))
        assertNull("not quiet long enough yet", quietLinkToEvict(links, t0 + quiet, quiet))

        val later = t0 + max + quiet
        val evicted = quietLinkToEvict(links, later, quiet)
        assertEquals("the quietest gives way", "silent1", evicted)
        links.remove(evicted)
        assertTrue("the new peer is dialed", shouldDialPeer(false, links.size, max))

        val talking = mapOf("talks" to later, "silent" to t0)
        assertEquals("a link with traffic stays", "silent", quietLinkToEvict(talking, later, quiet))
    }

    // ---- TASK-635: phone ↔ phone, one ACL ----

    /**
     * The field round of 2026-11-29: Redmi dialled Pixel while Pixel was
     * already Redmi's central. The device we hold as a peripheral link is
     * not dialled; one held as our own central link is not either.
     * Counterfactual: the decision on the central side alone
     * (`addr in centralAddrs`, as before) turns the first assertion red.
     */
    @Test
    fun a_peer_already_linked_as_our_central_is_not_dialled() {
        val pixel = "AA:BB:CC:DD:EE:01"
        assertTrue(
            "Pixel holds us as its peripheral: dialling it again opens a second link on one ACL",
            linkedInEitherRole(pixel, centralAddrs = emptyList(), serverAddrs = setOf(pixel)),
        )
        assertTrue(linkedInEitherRole(pixel, centralAddrs = listOf(pixel), serverAddrs = emptySet()))
        assertFalse(
            "control: a device linked in neither role is dialled",
            linkedInEitherRole(pixel, centralAddrs = listOf("AA:BB:CC:DD:EE:02"), serverAddrs = setOf("AA:BB:CC:DD:EE:03")),
        )
    }

    /**
     * The field round: `connection state=2` twice for one central
     * connection, the handshake twice, the second challenge refused, the
     * ACL dropped — 9 dials of 9 on the Redmi. The second report of an
     * address that is up starts nothing; after its disconnect the next
     * connection starts again. Counterfactual: `connected` returning `true`
     * always (no guard, as before) turns the second assertion red.
     */
    @Test
    fun a_second_connected_state_does_not_restart_the_handshake() {
        val connects = CentralConnects()
        val redmi = "AA:BB:CC:DD:EE:04"
        assertTrue("the first report starts the handshake", connects.connected(redmi))
        assertFalse("a repeat on the same connection starts nothing", connects.connected(redmi))
        assertTrue("control: another device is its own connection", connects.connected("AA:BB:CC:DD:EE:05"))
        connects.gone(redmi)
        assertTrue("after the disconnect a new connection starts again", connects.connected(redmi))
    }

    /**
     * TASK-890: Min on the Redmi was updated; the Pixel kept its link, sent data
     * into it and showed "nearby · Bluetooth", for the new process answered its
     * question.
     */
    @Test
    fun a_link_of_the_previous_process_is_refused_its_question() {
        fun asks(authed: Boolean = false, awaitsProof: Boolean = false, dropped: Int = 0, labelGiven: Boolean = true) =
            asksOnDeadSession(authed, awaitsProof, droppedBeforeAuth = dropped, labelGiven = labelGiven)
        assertTrue("it went on sending data", asks(dropped = 3))
        assertTrue("it sent nothing and never took this process's label", asks(labelGiven = false))
        assertFalse("a live link", asks(authed = true))
        assertFalse("a new handshake: the label is read first", asks())
        assertFalse("a handshake under way", asks(awaitsProof = true, dropped = 1))
    }

    /**
     * TASK-890: Min updated on the Pixel dialled the Redmi, which still held its own
     * link to the previous process and would ask on it only 40 s later.
     */
    @Test
    fun a_peer_that_connects_anew_is_asked_at_once() {
        val links = mapOf("aa11" to "AA:BB:CC:DD:EE:07", "bb22" to "AA:BB:CC:DD:EE:08")
        assertEquals("bb22", linkToAskAtOnce(links, "AA:BB:CC:DD:EE:08") { it })
        assertNull("no link of ours to it", linkToAskAtOnce(links, "AA:BB:CC:DD:EE:09") { it })
    }

    /**
     * TASK-890: the repeated connected state comes with an MTU report of its own
     * (Redmi Note 8 Pro, 0.1 s into the handshake, every dial). A second discovery
     * sends a second challenge, which the peer refuses, and the link never comes up.
     */
    @Test
    fun a_second_mtu_report_does_not_restart_the_handshake() {
        val connects = CentralConnects()
        val pixel = "AA:BB:CC:DD:EE:06"
        connects.connected(pixel)
        assertTrue("the first report starts the discovery", connects.mtuKnown(pixel))
        assertFalse("a repeat on the same connection starts nothing", connects.mtuKnown(pixel))
        connects.gone(pixel)
        connects.connected(pixel)
        assertTrue("a new connection starts again", connects.mtuKnown(pixel))
    }

    /**
     * TASK-635: the label read on IDENTITY decides before any handshake step. The same
     * label as a live central link means the same phone under another address; a label
     * our server gave out is someone presenting it. Counterfactual: a check that
     * answers `false` (the old order: nothing asked before the challenge) turns the
     * first two assertions red.
     */
    @Test
    fun a_held_label_stops_the_handshake_before_the_challenge() {
        val held = Any()
        val fresh = Any()
        val label = "aa".repeat(BleRadioManager.ID_LEN)
        assertTrue(
            "a live link holds the label: no challenge on this connection",
            centralLabelHeldElsewhere(mapOf(label to held), emptyMap(), label, fresh),
        )
        val ours = ByteArray(BleRadioManager.ID_LEN) { 0xAA.toByte() }
        assertTrue(
            "a label our server gave out",
            centralLabelHeldElsewhere(emptyMap<String, Any>(), mapOf("AA:BB:CC:DD:EE:06" to ours), label, fresh),
        )
        assertFalse(
            "control: the connection that holds it is not refused by itself",
            centralLabelHeldElsewhere(mapOf(label to held), emptyMap(), label, held),
        )
        assertFalse(
            "control: a label nobody holds goes on to the challenge",
            centralLabelHeldElsewhere(mapOf("bb".repeat(BleRadioManager.ID_LEN) to held), emptyMap(), label, fresh),
        )
    }

    /** TASK-862: a link is asked about once it is quiet, and again only a quiet spell after the answer. */
    @Test
    fun a_quiet_link_is_asked_about_and_an_answer_buys_another_spell() {
        val quiet = 40_000L
        val heard = mapOf("talking" to 100_000L, "silent" to 50_000L)
        assertEquals(emptyList<String>(), linksToAsk(heard, emptyMap(), 89_999L, quiet))
        assertEquals(listOf("silent"), linksToAsk(heard, emptyMap(), 90_000L, quiet))
        val answered = mapOf("silent" to 90_000L)
        assertEquals("answered just now", emptyList<String>(), linksToAsk(heard, answered, 129_999L, quiet))
        assertEquals(setOf("talking", "silent"), linksToAsk(heard, answered, 140_000L, quiet).toSet())
        assertEquals(
            "data after the answer counts",
            emptyList<String>(),
            linksToAsk(mapOf("silent" to 120_000L), answered, 140_000L, quiet),
        )
    }

    /** TASK-894: a message into a quiet link finds out by itself that nobody reads it there. */
    @Test
    fun data_into_a_quiet_link_takes_one_question_with_it() {
        val heard = mapOf("p" to 10_000L)
        val asked = HashMap<String, Long>()
        fun due(nowMs: Long, alive: Map<String, Long> = emptyMap()) =
            askBesideData("p", heard, alive, asked, nowMs, quietMs = 2_000L)
        assertFalse("the peer was heard just now", due(11_999L))
        assertTrue(due(12_000L))
        assertFalse("the next chunk of the same burst", due(12_001L))
        assertFalse("answered a moment ago", due(14_100L, mapOf("p" to 12_200L)))
        assertTrue("still sending, still nothing heard", due(14_200L, mapOf("p" to 12_200L)))
        assertFalse("no central link to it", askBesideData("q", heard, emptyMap(), asked, 99_000L, 2_000L))
    }
}
