// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.identity.AddressWidth
import uniffi.min_ffi.BleEphemeralSignature

/**
 * `BLE-IDENTITY-CHAR-WORLD-READABLE` — **MEASUREMENT OF A LEAK, NOT AN APPROVAL.**
 *
 * The test is green because it pins TODAY's behaviour, not because
 * the behaviour is correct. It asserts exactly one thing: an outsider who knows
 * nothing about us and has proved nothing about itself completes the peripheral side
 * of the handshake, presenting ONLY two correct LENGTHS — a 24-byte
 * write to RX and a 32-byte nonce to `AUTH_CHALLENGE` (the characteristic is declared
 * with `PERMISSION_WRITE`, not `PERMISSION_WRITE_ENCRYPTED`:
 * `BleRadioManager.kt:465-469`) — and walks away with 64 bytes of our long-lived
 * public keys, the same ones from connection to connection.
 *
 * **What did NOT flip with `SEC-BLE-SYMMETRIC-AUTH` (2026-09-01).** The fix
 * added a counter-proof for the central BEFORE `Authed`/registration in
 * `serverDeviceById`, but NOT before the answer to the challenge itself — the peripheral still
 * answers anyone who presents only two correct lengths
 * (this is legitimate in itself: the answer proves OUR identity, not
 * the central's, the same argument as for the READ of the Identity char). Therefore the lead
 * test [strangerReachesRespondAndTakesBothOurPublicKeys] —
 * `assertTrue("...", outcome is BleChallengeStateMachine.ChallengeOutcome.Respond)`
 * — **remains true**; only the response length grew from 128 to
 * `BleChallengeStateMachine.COMBINED_RESPONSE_LEN` (160: the same 64B signatures +
 * 64B of our keys + a new 32B counter nonce). World readability of the identity is
 * a separate line, NOT mine (`BLE-IDENTITY-CHAR-WORLD-READABLE`,
 * P1 privacy, no decision yet); closing it would mean changing the order of
 * challenge/response, not what happens AFTER it.
 *
 * **What flipped.** [strangerAlsoOpensTheDataPathUnderAClaimedAddress] —
 * before the fix one answer to the challenge opened the data path (`Authed` at once).
 * Now `Authed` is set only by `peripheralOnPeerProof` (the second round,
 * the central proves ownership of the claimed id) — this same hole was the common root with
 * `BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION-GATE-IS-FREE`
 * (see `BleServerDeviceMapEvictionTest`, `BleSymmetricAuthTest`).
 *
 * **What the test does NOT assert.** It does not assert that from the leaked 64 bytes
 * the address is derived. It is not: the address is `SHA-256(X25519‖Ed25519‖ML-DSA-65)`
 * (`crates/min-identity/src/lib.rs:556-566`), and the ML-DSA key (1952 B) does not travel over GATT
 * at all. A separate instrument for this already exists in Rust —
 * `min-identity` `tests::identity_roundtrip_bytes` with the string
 * `assert_ne!(unbound.hash(), pub_id.hash(), "core-hash != binding-hash")`
 * (`lib.rs:795`). The address equation is not computed here and must not be
 * (`BLE-AUTH-HASH-PQ-MISMATCH`: a second copy of the equation on the Kotlin side already
 * existed and was wrong). The harm here is different and does not depend on deriving
 * the address: 64 bytes on their own are a stable identifier that survives RPA rotation.
 *
 * **`BLE-IDENTITY-CHAR-WORLD-READABLE` is closed by this same commit** — in production.
 * Both arms (READ of the Identity char / RX-write under (a), `ed_pub`/`x25519_pub` in
 * AUTH_RESPONSE/AUTH_PEER_RESPONSE under (b)) now mint/sign
 * a one-off value for EACH connection — [linkLabel]/`mintLinkLabel`
 * and `uniffi.min_ffi.bleEphemeralSign` respectively.
 * [linkLabelMintsFiftyDistinctLabelsNoneEqualToOwnId] measures this DIRECTLY (calls the
 * real `mintLinkLabel` — pure Kotlin, no FFI). [ephemeralSignMintsFiftyDistinctTails]
 * measures only the SEAM: `testDebugUnitTest` is a bare JVM, and the real native FFI
 * (`.so` — an android target) cannot be called here, so the arm checks that the FSM
 * honestly puts DIFFERENT values on the wire if it is fed a different value on each call
 * different — which is what the real `ble_ephemeral_sign` does on its side
 * of the boundary (its own test is there too —
 * `min-ffi/tests/sign_verify_roundtrip.rs`). The other arms of this file
 * ([strangerReachesRespondAndTakesBothOurPublicKeys] and others) deliberately
 * keep `machine()`'s `ephemeralSign` constant — they check the PROPERTY
 * of the FSM (it passes through verbatim what it was given), not a concrete production value.
 */
class BleIdentityLeakTest {

    /** Our long-lived public keys. Distinguishable, so that a miss is visible. */
    private val ownEdPub = ByteArray(32) { 0xE0.toByte() }
    private val ownXPub = ByteArray(32) { 0x11 }

    /** Our address — what `BleRadioManager` hands out from the Identity char (`:550`). */
    private val ownAdvertisedId = ByteArray(AddressWidth.BYTES) { i -> (0x40 + i).toByte() }

    /** Bytes that an outsider writes as its first write. Not linked to anyone. */
    private fun strangerClaim(fill: Int) = ByteArray(AddressWidth.BYTES) { fill.toByte() }

    /**
     * Call counters — evidence of EXECUTION, not of the absence of an exception.
     * `sign` > 0 means the transition really ran (we signed the foreign nonce);
     * `verify` == 0 means nothing about the counterpart was asked.
     */
    private class Probe {
        var sign = 0
        var verify = 0
    }

    /**
     * Shared FSM stub: `ephemeralSign` returns a CONSTANT pair
     * (`ownEdPub`/`ownXPub`) on any call — a pure check that the FSM
     * passes verbatim onto the wire what it was given, regardless of
     * where it came from. `uniffi.min_ffi.bleEphemeralSign` — the real FFI —
     * cannot be called here: `testDebugUnitTest` is a bare JVM without Robolectric,
     * the native `.so` (android target, arm64-v8a/x86_64) is not loaded for it
     * in any call in this file, and there is no such precedent in any
     * neighbouring test (all of them fake the same — `fakeSign`/
     * `fakeVerify` next to it). The per-connection varying scenario —
     * [ephemeralSignMintsFiftyDistinctTails] has its OWN stub, separate from
     * `machine()`'s stub.
     */
    private fun machine(probe: Probe): BleChallengeStateMachine =
        BleChallengeStateMachine(
            ephemeralSign = { nonce ->
                probe.sign++
                // Deterministic 64-byte "signature": the role's content does not
                // matter, only the length does — the FSM checks exactly that.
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
     * Questions 1 and 2 at once: what the peripheral requires and what an outsider walks away with.
     *
     * Prints the numbers and checks them — "did not fail" would mean nothing here,
     * because today's behaviour is exactly the successful pass.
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
            "[LEAK] claimed=${claim.size}B (${claim.toHexString()}) " +
                "nonce=${nonce.size}B → outcome=${outcome::class.simpleName}",
        )
        assertTrue(
            "TODAY a stranger passes; once the leak is closed — this becomes Reject",
            outcome is BleChallengeStateMachine.ChallengeOutcome.Respond,
        )
        val payload = (outcome as BleChallengeStateMachine.ChallengeOutcome.Respond).payload

        // The keys lie in the fixed bytes SIG_LEN..RESPONSE_LEN; beyond that
        // (RESPONSE_LEN..COMBINED_RESPONSE_LEN) is the counter nonce
        // (`SEC-BLE-SYMMETRIC-AUTH`); it is fresh in every session and is unrelated to the
        // "leak of long-lived keys" — so we do not take it into keyTail.
        val keyTail = payload.copyOfRange(
            BleChallengeStateMachine.SIG_LEN,
            BleChallengeStateMachine.RESPONSE_LEN,
        )
        println(
            "[LEAK] gave ${payload.size}B = signature ${BleChallengeStateMachine.SIG_LEN}B + " +
                "keys ${keyTail.size}B + counter nonce ${BleChallengeStateMachine.NONCE_LEN}B; " +
                "ed=${keyTail.copyOfRange(0, 32).toHexString()} x=${keyTail.copyOfRange(32, 64).toHexString()}",
        )
        assertEquals(
            "response length (SEC-BLE-SYMMETRIC-AUTH: +32B counter-nonce)",
            BleChallengeStateMachine.COMBINED_RESPONSE_LEN,
            payload.size,
        )
        assertEquals("of which public keys", 64, keyTail.size)
        assertArrayEquals("our Ed25519 pub went out verbatim", ownEdPub, keyTail.copyOfRange(0, 32))
        assertArrayEquals("our X25519 pub went out verbatim", ownXPub, keyTail.copyOfRange(32, 64))

        println(
            "[LEAK] proof of execution: sign=${probe.sign} verify=${probe.verify}",
        )
        assertEquals("we EXECUTED the signature over the foreign nonce (and key handout is one call)", 1, probe.sign)
        assertEquals("nothing asked about the counterpart (verify)", 0, probe.verify)

        // The address does not travel in the reply — another characteristic hands it out.
        assertFalse(
            "the address is served by the Identity characteristic separately, not in the 128B response",
            payload.toHexString().contains(ownAdvertisedId.toHexString()),
        )
    }

    /**
     * Question 1 with a count of what was examined: the peripheral requires EXACTLY two lengths
     * and nothing else. Both axes are swept in full, not selectively.
     *
     * TASK-461: the RX label no longer gates the challenge (a 0.0.17 central writes it after
     * the proof), so the id axis asks two things — which lengths are taken as the label
     * (only the address width), and which ones still get the challenge answered (all of them).
     */
    @Test
    fun peripheralDemandsExactlyTwoLengthsAndNothingElse() {
        // Both axes are swept in full. The numbers are not literals: the address width comes
        // from Rust (`AddressWidth`), so the axis bound and the count of what was examined
        // computed from the axis itself — otherwise they would diverge silently on a width change.
        val sweep = 0..64
        assertTrue("the axis must cover the address width", AddressWidth.BYTES in sweep)
        assertTrue("the axis must cover the nonce length", BleChallengeStateMachine.NONCE_LEN in sweep)

        val idLensAccepted = mutableListOf<Int>()
        val idLensAnswered = mutableListOf<Int>()
        var idLensExamined = 0
        for (n in sweep) {
            idLensExamined++
            val probe = Probe()
            val fsm = machine(probe)
            val addr = "AA:BB:CC:01:00:%02x".format(n)
            if (fsm.peripheralOnIdWrite(addr, ByteArray(n) { 0x33 })) idLensAccepted += n
            val outcome = fsm.peripheralOnChallenge(
                addr,
                ByteArray(BleChallengeStateMachine.NONCE_LEN) { 0x77 },
            )
            if (outcome is BleChallengeStateMachine.ChallengeOutcome.Respond) idLensAnswered += n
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
            "[LEAK] id lengths examined: $idLensExamined, accepted: $idLensAccepted, " +
                "answered: $idLensAnswered; " +
                "nonce lengths examined: $nonceLensExamined, accepted: $nonceLensAccepted",
        )
        assertEquals("the whole id-length axis was swept", sweep.count(), idLensExamined)
        assertEquals("the whole nonce-length axis was swept", sweep.count(), nonceLensExamined)
        assertEquals(
            "the only id length taken as the label is the address width",
            listOf(AddressWidth.BYTES),
            idLensAccepted,
        )
        assertEquals(
            "TASK-461: the challenge is answered whatever came before it on RX",
            sweep.toList(),
            idLensAnswered,
        )
        assertEquals(
            "the only requirement on nonce is 32 bytes",
            listOf(BleChallengeStateMachine.NONCE_LEN),
            nonceLensAccepted,
        )
    }

    /**
     * The content of the claimed address is not examined at all: five unrelated
     * values of the required width; all five pass.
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
            "[LEAK] claimed addresses examined=$examined, passed=$responded",
        )
        assertEquals("all examined", 5, examined)
        assertEquals("all passed — content is not checked", 5, responded)
    }

    /**
     * The price of the leak: the same 64 bytes on three unrelated connections with
     * different transport addresses and different nonces. RPA rotation does not protect
     * against such an observer — it links sessions by keys, not by address.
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
                "session $i passed (today's behaviour)",
                outcome is BleChallengeStateMachine.ChallengeOutcome.Respond,
            )
            val payload = (outcome as BleChallengeStateMachine.ChallengeOutcome.Respond).payload
            // Only the fixed key part — the trailing counter
            // nonce (`SEC-BLE-SYMMETRIC-AUTH`) is fresh in every session by
            // construction; including it here would break exactly what this
            // test measures (the match of the LONG-LIVED keys).
            tails += payload.copyOfRange(
                BleChallengeStateMachine.SIG_LEN,
                BleChallengeStateMachine.RESPONSE_LEN,
            )
        }
        val distinct = tails.map { it.toHexString() }.distinct()
        println(
            "[LEAK] sessions=$sessions, distinct 64-byte tails=${distinct.size} " +
                "(${distinct.first()})",
        )
        assertEquals("three sessions run", 3, sessions)
        assertEquals("the identifier is the same in all three", 1, distinct.size)
    }

    /**
     * The second half of the same transition — **flipped** by the fix
     * `SEC-BLE-SYMMETRIC-AUTH` (it was a separate backlog line; the document
     * announced exactly this flip). BEFORE the fix: having answered the challenge,
     * the peripheral also opened the data path to the outsider, attributing chunks
     * to the address that it named itself — the same root as
     * `BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION-GATE-IS-FREE`
     * (the historical red measurement before the fix — `BleServerDeviceMapEvictionTest`,
     * 5 of 5). Now the answer to the challenge (proof of OUR identity)
     * does not open the data path: `peripheralOnPeerProof` is still needed — the central
     * must prove ownership of the claimed id.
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
            "[LEAK] data-chunk decisions: before id=${beforeId::class.simpleName}, " +
                "before challenge=${beforeChallenge::class.simpleName}, " +
                "after the FIRST round=${afterChallenge::class.simpleName}",
        )
        assertTrue(
            "before the write, id — drop",
            beforeId is BleChallengeStateMachine.PeripheralIngestDecision.Drop,
        )
        assertTrue(
            "before the challenge — drop",
            beforeChallenge is BleChallengeStateMachine.PeripheralIngestDecision.Drop,
        )
        assertTrue(
            "challenge still accepted — this proves OUR identity, not central's",
            challengeOutcome is BleChallengeStateMachine.ChallengeOutcome.Respond,
        )
        assertTrue(
            "after the FIRST round — drop (was Forward before the fix)",
            afterChallenge is BleChallengeStateMachine.PeripheralIngestDecision.Drop,
        )
        assertFalse(
            "FSM does NOT count it Authed after one round (was true before the fix)",
            fsm.peripheralIsAuthed(addr),
        )

        // Without the counter-proof, further chunks are also dropped, however many are sent.
        val stillAfter = fsm.peripheralOnDataChunk(addr)
        assertTrue(stillAfter is BleChallengeStateMachine.PeripheralIngestDecision.Drop)
    }

    /**
     * Arm A (`BLE-IDENTITY-CHAR-WORLD-READABLE`, arm (a)/(a')): [linkLabel]
     * holds its word only if `mint` really mints a DIFFERENT value for each DIFFERENT
     * `deviceAddr`. `mint` here is `::mintLinkLabel` ITSELF (the real production function
     * in `BleRadioManager.kt`, pure Kotlin — `SecureRandom`, no FFI, so a direct call from
     * the JVM test is safe), wrapped only in a call counter.
     * `ownId` below is not a production value (the field `BleRadioManager.ownId`
     * was removed together with the fix), but a SENTINEL of the old pre-fix behaviour
     * (`{ ownId }`, a constant): the assert "no label equals ownId" remains
     * meaningful precisely as a guard against regression to a constant.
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
            "[LEAK-A] deviceAddr examined=$n, distinct labels=${distinct.size}, " +
                "equal to ownId=$equalToOwn, mint executed=$mintCalls",
        )
        assertEquals("mint executed for each new deviceAddr", n, mintCalls)
        assertEquals("N distinct deviceAddr values give N distinct labels", n, distinct.size)
        assertEquals("no label equals ownId", 0, equalToOwn)
        assertTrue(
            "label width == AddressWidth.BYTES",
            labels.all { it.size == AddressWidth.BYTES },
        )
    }

    /**
     * Arm B (`BLE-IDENTITY-CHAR-WORLD-READABLE`, arm (b)): the inverse of
     * [strangerReachesRespondAndTakesBothOurPublicKeys] — N=50 connections
     * must yield 50 DIFFERENT 64-byte tails (`ed_pub‖x25519_pub`), not
     * the same long-lived one.
     *
     * Not through the shared `machine()` — it deliberately keeps `ephemeralSign`
     * constant for the other arms of this file (see its doc block). Here —
     * its OWN FSM with an `ephemeralSign` that mints a DIFFERENT value on each call
     * (`SecureRandom`, one instance per call — the real `ble_ephemeral_sign`
     * in production does the same on its side of the boundary; calling the FFI itself
     * from here is not possible: a bare JVM test, no native `.so`, see the class doc).
     * The test checks a PROPERTY of the FSM (it puts on the wire exactly what was supplied,
     * without caching between calls), not the randomness of the Rust generator itself
     * — that is checked in `min-ffi/tests/sign_verify_roundtrip.rs`.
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
                "scene precondition: challenge accepted, got $outcome"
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
            "[LEAK-B] connections=$n, distinct tails=${distinct.size}, " +
                "equal to long-lived keys=$equalToOwnLongLived, probe.sign=$signCalls",
        )
        assertEquals("probe.sign executed once per connection", n, signCalls)
        assertEquals("N=$n connections give N distinct 64-byte tails", n, distinct.size)
        assertEquals("no tail equals the node's long-lived keys", 0, equalToOwnLongLived)
    }

    private fun ByteArray.toHexString(): String = joinToString("") { "%02x".format(it) }
}
