// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import java.util.concurrent.ConcurrentHashMap
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Ignore
import org.junit.Test
import org.min.android.identity.AddressWidth
import uniffi.min_ffi.BleEphemeralSignature

/**
 * `BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION-GATE-IS-FREE` — **MEASUREMENT
 * of the `UNCONFIRMED` half, NOT an approval.**
 *
 * ⚠️ The measurement below was taken BEFORE the fix `SEC-BLE-SYMMETRIC-AUTH` (5 of 5 links
 * of the attacker evicted the real peer's entry, HEAD `099252a` frame). The file itself
 * calls the LIVE `BleChallengeStateMachine` via `peripheralOnChallenge`, and not
 * a frozen copy, so the first test below checks ONE round —
 * a contract that the fix of this same commit abolished (registration now
 * waits for `peripheralOnPeerProof`, the second round). It must not stay executable
 * and red (release gate), and rewriting it to the new contract would mean
 * duplicating the old measurement of the SAME scene AFTER the fix in `BleSymmetricAuthTest`
 * (the real binding oracle: VERIFIED/MISMATCH on the real keys, not a common
 * permissive pass). That measurement was removed together with the oracle — see the last paragraph.
 * `@Ignore` — more honest than deletion without permission: the number is recorded
 * here (5 of 5 — in the first paragraph and in the reason for `@Ignore`), and the test does not
 * hide it, it names it directly.
 *
 * The previous entry recorded with numbers only that the "after auth" gate on
 * `BleRadioManager.kt` is passed by anyone (`BleIdentityLeakTest`, 5 of 5
 * arbitrary claimed ids drive the peripheral FSM to `Authed`). The second
 * half — "and `serverDeviceById` is really evicted by that" — was
 * recorded by reading, not by an instrument. Here it is measured: the scene below first
 * drives the REAL peer to `Authed` on its link and registers it
 * (exactly what `BleRadioManager` does on the `AUTH_CHALLENGE` branch, only
 * through the extracted [registerAuthedServerPeer] — the GATT stack's `put` itself is not
 * involved, and today's calling code is checked only by reading). Then the
 * attacker, on a DIFFERENT connection, claims the SAME identity hash, passes
 * the SAME challenge/response (without knowing any secret of the real peer —
 * `verifyCallback` in the test deliberately passes everyone, as today's
 * one-sided FSM de facto does), and its `put` silently evicts the entry of the
 * real peer.
 *
 * **The class is the same as `SEC-BLE-SYMMETRIC-AUTH`** (see the doc block of
 * [BleChallengeStateMachine]): both entries share a root — the transition to
 * `Authed` on the peripheral side asks nothing about the counterpart.
 *
 * The measurement was taken BEFORE the fix `SEC-BLE-SYMMETRIC-AUTH` in this same file.
 * `BLE-IDENTITY-CHAR-WORLD-READABLE` then removed the binding oracle itself
 * (`bindingCallback`/`BleIdentityBinding`) — the question "MISMATCH instead of a second
 * registration" no longer makes sense: the pairing is one-off, and there is nothing to
 * check the address against by construction. The current test of the same class (symmetry of both
 * rounds) is `BleSymmetricAuthTest`.
 *
 * So on 2026-09-08 the previous post-fix measurement of this scene,
 * `symmetricAuthClosesTheEvictionForAKnownPeer`, was removed from `BleSymmetricAuthTest`:
 * it checked that MISMATCH stops an attacker with a foreign id, but there was nothing
 * left to compare the id against. The scene of this file no longer describes production either: the
 * same
 * task no longer keys `serverDeviceById` by the claimed id. The RX branch of
 * `BleRadioManager` does not read the contents of the first write, and takes the key as a label
 * that the peripheral mints itself on `device.address`
 * (`linkLabel(device.address, ::mintLinkLabel, serverLabelByAddr)`) — there is nothing
 * to claim a foreign id with. That different connections get different keys and that `put`
 * does not evict the first one's entry is measured by
 * [aSecondLinkGetsItsOwnLabelKeyAndEvictsNothing] (with a counterfactual arm
 * keying all links by one id). One can evict another peer's entry only
 * with the same `device.address`, while its label is in `serverLabelByAddr`
 * (it is deleted on disconnect). That `BleRadioManager` wires the helpers
 * exactly this way was read in the code, not measured by an instrument — `UNCONFIRMED`.
 */
class BleServerDeviceMapEvictionTest {

    private val realPeerId = ByteArray(AddressWidth.BYTES) { 0x11 }
    private val realPeerHex = realPeerId.bleIdHex()

    /**
     * FSM reproducing TODAY'S (pre-fix) behaviour: verify
     * passes anyone — exactly what `BleIdentityLeakTest` measured for
     * one claimed id; it is used twice here, on two links.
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
     * The head measurement. Prints numbers at each step: how many entries are in the
     * map, what `put` returned, what is left under the real peer's key.
     *
     * BEFORE the fix: `reachPeripheralAuthed` (one round) really drove both
     * sides to `Authed` — the numbers are recorded by the assertions of the test below (`put`
     * returned the real peer's entry, one entry in the map), the outcome for the
     * attacker's links is in the reason for `@Ignore`. AFTER the fix of the same
     * commit `peripheralOnChallenge` no longer moves the FSM to `Authed`
     * (a second round is needed, `peripheralOnPeerProof`) — `realReached` from
     * the precondition "the real peer is Authed" became `false`, and a live run of this test
     * is red structurally, not by regression. `@Ignore`, I am not rewriting it to
     * the new contract: the scene keys the map by the claimed id, and production no longer
     * keys it that way (see the header). That any claimed id passes both
     * rounds of the FSM is measured by
     * `BleSymmetricAuthTest.symmetricAuthStillAdmitsUnknownPeerWithSameRightsAsCentral`;
     * the current keying of the map — [aSecondLinkGetsItsOwnLabelKeyAndEvictsNothing];
     * the bare mechanics of `put` under one key —
     * [evictionSucceedsForEveryAttackerLinkExamined].
     */
    @Ignore(
        "Pre-fix scenario: peripheralOnChallenge no longer leads to " +
            "Authed in one round (SEC-BLE-SYMMETRIC-AUTH). The numbers of this " +
            "measurement: eviction on 5 of 5 attacker links. The post-fix version of " +
            "the same scene was removed on 2026-09-08 together with the binding oracle " +
            "(BLE-IDENTITY-CHAR-WORLD-READABLE). See the file header.",
    )
    @Test
    fun aStrangerClaimingAKnownPeersIdEvictsItsRoutingEntry() {
        val serverDeviceById = ConcurrentHashMap<String, String>()

        // Step 1: the real peer reaches Authed on its link and
        // registers — exactly what the AUTH_CHALLENGE branch does today.
        val realAuth = permissiveFsm()
        val realLink = "AA:BB:CC:00:00:01"
        val realReached = reachPeripheralAuthed(realAuth, realLink, realPeerId)
        val evictedByReal = registerAuthedServerPeer(realPeerHex, "device-of-the-real-peer", serverDeviceById)

        println(
            "[EVICT] step1: real reached Authed=$realReached, put returned (was empty)=$evictedByReal, " +
                "map=${serverDeviceById.toMap()}",
        )
        assertTrue("precondition: real peer Authed", realReached)
        assertNull("precondition: map was empty", evictedByReal)
        assertEquals("device-of-the-real-peer", serverDeviceById[realPeerHex])

        // Step 2: the attacker on a DIFFERENT link claims the SAME id. It knows none
        // of the real peer's secrets — the `ownPubKeys` keys in `permissiveFsm`
        // are deliberately shared by both FSM instances of the test (today's code
        // does not check whether they match the real ones).
        val attackerAuth = permissiveFsm()
        val attackerLink = "AA:BB:CC:00:00:99"
        val attackerReached = reachPeripheralAuthed(attackerAuth, attackerLink, realPeerId)
        assertTrue(
            "the attacker also reaches Authed, through the same gate that BleIdentityLeakTest measured",
            attackerReached,
        )

        val evictedByAttacker =
            registerAuthedServerPeer(realPeerHex, "device-of-the-attacker", serverDeviceById)

        println(
            "[EVICT] step2: attacker reached Authed=$attackerReached, put evicted=$evictedByAttacker, " +
                "map after=${serverDeviceById.toMap()}",
        )

        // Proof of execution: put really PERFORMED the eviction, and did not merely
        // "not fail" — the returned value is the transition itself.
        assertEquals(
            "put returned the REMOVED entry of the real peer: the transition was performed, not merely not failed",
            "device-of-the-real-peer",
            evictedByAttacker,
        )
        assertEquals(
            "under the real peer's key is now the attacker's device",
            "device-of-the-attacker",
            serverDeviceById[realPeerHex],
        )
        assertEquals("the map does not grow: one key, one entry", 1, serverDeviceById.size)
    }

    /**
     * The same transition, but it counts BOTH outcomes over 5 different claimed
     * MAC links of the attacker — the power of the measurement, not a single anecdote.
     *
     * ⚠️ It stays green AFTER the fix `SEC-BLE-SYMMETRIC-AUTH` too — but not
     * because the hole is still alive. The test calls `registerAuthedServerPeer`
     * UNCONDITIONALLY (it does not gate it on the result of `reachPeripheralAuthed`),
     * i.e. it measures the bare mechanics of `put` itself (it did not change and
     * should not), not the current reachability of this call from the production code.
     * The current reachability with the real FSM gate is the previous test above
     * (`@Ignore`) and `BleSymmetricAuthTest`. Read "5 of 5" here as
     * "put evicts, if it is called", not as "the hole is open". The key of
     * another entry from another connection cannot be obtained in production: the key is
     * the connection label, not the claimed id (the file header). Different keys on
     * different links at the level of the helpers are measured by
     * [aSecondLinkGetsItsOwnLabelKeyAndEvictsNothing]; the wiring in
     * `BleRadioManager` was read, not measured — `UNCONFIRMED`.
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
            // Restore the real peer between attempts, so that each
            // attack starts from the same scene (do not accumulate the effect).
            registerAuthedServerPeer(realPeerHex, "device-of-the-real-peer", serverDeviceById)
        }
        println("[EVICT] attacker links examined=$examined, evictions=$evicted")
        assertEquals("all 5 examined", 5, examined)
        assertEquals("eviction happened on each", 5, evicted)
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
