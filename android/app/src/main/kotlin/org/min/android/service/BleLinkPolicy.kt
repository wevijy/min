// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import java.security.SecureRandom
import java.util.concurrent.ConcurrentMap
import org.min.android.identity.AddressWidth
import uniffi.min_ffi.NodeApi

/**
 * `BLE-GATT-READ-IGNORES-OFFSET`: the tail of the characteristic value for ATT
 * READ_BLOB. `null` means the offset is past the end of the value, so the response goes out as
 * `GATT_INVALID_OFFSET`, not silently the start of the buffer again.
 *
 * A separate function, not an expression in the callback: the callback pulls in the BLE stack and
 * cannot be unit-tested, while the offset arithmetic can be (same trick as
 * [BleChallengeStateMachine], extracted from this file for the test).
 */
internal fun attReadSlice(value: ByteArray, offset: Int): ByteArray? =
    if (offset < 0 || offset > value.size) null else value.copyOfRange(offset, value.size)

/**
 * TASK-306: bring the radio up with [steps]; if one throws, [rollBack] tears
 * down whatever came up and the radio is not left "started" but dead.
 * `false` = the start failed and was rolled back.
 */
internal fun startOrRollBack(steps: () -> Unit, rollBack: () -> Unit): Boolean =
    try {
        steps()
        true
    } catch (e: RuntimeException) {
        rollBack()
        false
    }

/** Identity hash in lowercase hex. Kept apart from the [BleRadioManager] member so that
 *  extracted decisions do not pull the class (and with it the BLE stack) into unit tests. */
internal fun ByteArray.bleIdHex(): String = joinToString("") { "%02x".format(it) }

/**
 * `BLE-IDENTITY-CHAR-WORLD-READABLE`: a one-off label for the GATT connection
 * instead of the stable `ownId`. Minted EXACTLY once per `deviceAddr` (via
 * [cache]) and then returned with the same value. Otherwise repeated READs of the
 * Identity char at different offsets ([attReadSlice]) would slice DIFFERENT buffers, and
 * the first write to RX and the later read of the Identity char on the same connection
 * would disagree.
 *
 * A pure function for testing (same trick as [attReadSlice],
 * [registerAuthedServerPeer]): the caller supplies [mint] and [cache] itself,
 * so the source of randomness is checked without the BLE stack.
 */
internal fun linkLabel(
    deviceAddr: String,
    mint: () -> ByteArray,
    cache: MutableMap<String, ByteArray>,
): ByteArray = cache.getOrPut(deviceAddr, mint)

/**
 * The real source of [linkLabel]: `SecureRandom`, width
 * [AddressWidth.BYTES] (the same width `ownId` had, so `attReadSlice`/
 * `warnIdentityLength`/`BLE-IDENTITY-CHAR-MTU` stay unaffected).
 */
internal fun mintLinkLabel(): ByteArray =
    ByteArray(AddressWidth.BYTES).also { SecureRandom().nextBytes(it) }

/**
 * `BLE-EGRESS-NO-AUTH-GATE`, central side: may an outgoing chunk be written to the
 * RX of a peer we connected to?
 *
 * The old pump asked nothing about this: authentication gated receiving but not
 * sending, so the node's traffic went to a side that had not proven it owns the key.
 * The decision was moved out of the pump, because the pump pulls in `NodeApi` and GATT,
 * while the question itself is pure (same trick as [attReadSlice]).
 */
internal fun egressToLinkedPeripheralAllowed(
    auth: BleChallengeStateMachine,
    deviceAddr: String,
): Boolean = auth.centralIsAuthed(deviceAddr)

/**
 * `BLE-EGRESS-NO-AUTH-GATE`, peripheral side: may a NOTIFY be sent to a
 * central that connected to us?
 *
 * A CCCD subscription (`subscribed`) proves nothing: anyone who can reach the GATT
 * server can set it. The previous revision looked at that alone.
 */
internal fun egressToSubscribedCentralAllowed(
    auth: BleChallengeStateMachine,
    deviceAddr: String,
    subscribed: Boolean,
): Boolean = subscribed && auth.peripheralIsAuthed(deviceAddr)

/**
 * `BLE-UNBOUNDED-CONCURRENT-DIAL`: whether to open one more central connection.
 *
 * `activeLinks` = links being dialed + links already established. Without a cap, a dense air
 * opened as many GATT clients as it managed to scan, and the Android stack
 * started returning `status=133` and dropped the live links as well.
 *
 * `BLE-MAC-ARBITRATION-DEAD`: the decision deliberately has **no** MAC input. The
 * ordering "the smaller MAC initiates connect" was here, but it was not an arbitration:
 * `BluetoothAdapter.getAddress()` returns a constant to our own app, while a neighbour's
 * address is real and rotates.
 */
internal fun shouldDialPeer(
    alreadyConnected: Boolean,
    activeLinks: Int,
    maxLinks: Int,
): Boolean = !alreadyConnected && activeLinks < maxLinks

/**
 * TASK-635: whether this side already has a link to the device at [addr] in
 * either role. Two phones are each central and peripheral, and one of them
 * dialled the other while the other held it as a central: one ACL, two GATT
 * links. The field round of 2026-11-29 (Redmi ↔ Pixel) lost the working
 * link that way — the second link's failed handshake dropped the shared ACL.
 * A device that is our central already is not dialled.
 */
internal fun linkedInEitherRole(addr: String, centralAddrs: Collection<String>, serverAddrs: Collection<String>): Boolean =
    addr in centralAddrs || addr in serverAddrs

/**
 * TASK-635: `STATE_CONNECTED` once per GATT client. The field round saw the
 * central get it twice for one connection (9 dials of 9 on the Redmi) and run
 * the handshake twice; the peer refused the second challenge
 * (`OUT_OF_ORDER`) and the central's disconnect took the shared ACL down.
 * [connected] is `true` for the first report of an address, until [gone].
 *
 * TASK-890: the repeated state brings its own MTU report, and that one began
 * the discovery again, so the handshake ran twice all the same. [mtuKnown] is
 * `true` for the first MTU report of a connection.
 */
internal class CentralConnects {
    private val up: MutableSet<String> = java.util.concurrent.ConcurrentHashMap.newKeySet()
    private val withMtu: MutableSet<String> = java.util.concurrent.ConcurrentHashMap.newKeySet()

    fun connected(addr: String): Boolean = up.add(addr)

    fun mtuKnown(addr: String): Boolean = withMtu.add(addr)

    fun gone(addr: String) {
        up.remove(addr)
        withMtu.remove(addr)
    }

    fun clear() {
        up.clear()
        withMtu.clear()
    }
}

/**
 * TASK-494: the central link that gives way when [shouldDialPeer] refuses a new
 * peer for the cap: the one whose last inbound data is oldest, and only once it
 * has been quiet for [quietMs]. `null` — none gives way, the new peer waits.
 *
 * The handshake proves only a one-off pair, so anyone can pass it; four links that
 * then stay silent would keep this side from dialing anyone else. Eviction, not an
 * idle timeout: nothing is cut while the cap has room, so a quiet neighbour that is
 * the only link stays, and no timer wakes the radio; a link is cut only when a
 * new peer needs its slot, and only one quiet longer than an honest neighbour,
 * which announces every 240 s ± 10 %, ever is ([HELD_LINK_QUIET_MS]).
 *
 * [lastInboundMs]: peer label (hex) → when its link last delivered data, or was
 * claimed if it never did.
 */
internal fun quietLinkToEvict(lastInboundMs: Map<String, Long>, nowMs: Long, quietMs: Long): String? =
    lastInboundMs.entries
        .filter { nowMs - it.value >= quietMs }
        .minByOrNull { it.value }
        ?.key

/**
 * TASK-890: whether the question of [linksToAsk] comes from a central whose
 * session ended with the previous process of this Min. The connection outlives
 * the process, so that central goes on sending data, all of it dropped here
 * ([droppedBeforeAuth]), while the new process answers "Min runs" and keeps the
 * dead link up. Refused, the central lets the link go. A central that starts a
 * handshake sends no data ahead of it and reads the label first: one this
 * process gave no label ([labelGiven]) is of the previous one even if it has
 * sent nothing yet.
 */
internal fun asksOnDeadSession(
    authed: Boolean,
    awaitsProof: Boolean,
    droppedBeforeAuth: Int,
    labelGiven: Boolean,
): Boolean = !authed && !awaitsProof && (droppedBeforeAuth > 0 || !labelGiven)

/**
 * TASK-890: our central link (peer label, hex) to [addr], which has just
 * connected to our server. A peer whose Min started anew dials us while we
 * still hold the link to its previous process: that link is asked now, not
 * after the quiet time of [linksToAsk]. A peer that runs on answers it.
 */
internal fun <T> linkToAskAtOnce(links: Map<String, T>, addr: String, addrOf: (T) -> String): String? =
    links.entries.firstOrNull { addrOf(it.value) == addr }?.key

/**
 * TASK-862: the central links to ask "is Min still there": quiet for [quietMs],
 * counted from the last inbound data or the last answered question
 * ([lastAliveMs], same key), whichever is later.
 *
 * A Min that was stopped takes its GATT service with it but not the
 * connection, which belongs to the two Bluetooth stacks: a link this side
 * opened stays up with nobody behind it, and the contact stays "nearby". A
 * write with response tells the two apart on every Android version: a running
 * Min, minimised or not, answers it, a missing service is an ATT error.
 */
internal fun linksToAsk(
    lastInboundMs: Map<String, Long>,
    lastAliveMs: Map<String, Long>,
    nowMs: Long,
    quietMs: Long,
): List<String> =
    lastInboundMs.filter { (peer, at) -> nowMs - maxOf(at, lastAliveMs[peer] ?: at) >= quietMs }.keys.toList()

/**
 * TASK-894: what the peripheral notifies on AUTH_RESPONSE instead of a response when it
 * holds a connection from before its start: the session on it is gone. The length alone
 * tells it from a response, which a peer mid-handshake must not mistake it for.
 */
internal val STARTED_ANEW: ByteArray = byteArrayOf(0)

/** TASK-894: [payload] on AUTH_RESPONSE says the peer's Min was started anew ([STARTED_ANEW]). */
internal fun saysStartedAnew(payload: ByteArray): Boolean = payload.contentEquals(STARTED_ANEW)

/**
 * TASK-894: whether data going out to [peer] takes the question of [linksToAsk] with it.
 *
 * A data write asks for no answer, so a Min that was restarted gets what is meant for
 * the process before it, drops it, and this side writes on until the quiet time is over.
 * The question is refused there at once. It goes along when nothing came from the peer
 * for [quietMs], and not more often than that ([lastAskedMs], written here): a burst of
 * chunks takes one, a conversation takes none.
 */
internal fun askBesideData(
    peer: String,
    lastInboundMs: Map<String, Long>,
    lastAliveMs: Map<String, Long>,
    lastAskedMs: MutableMap<String, Long>,
    nowMs: Long,
    quietMs: Long,
): Boolean {
    val heard = lastInboundMs[peer] ?: return false
    val last = maxOf(heard, lastAliveMs[peer] ?: heard, lastAskedMs[peer] ?: heard)
    if (nowMs - last < quietMs) return false
    lastAskedMs[peer] = nowMs
    return true
}

/** `BLE-PREPARED-WRITE-UNHANDLED`: what to do with a fragment of an ATT write. */
internal enum class BleWriteDisposition {
    /** A normal write: we run the protocol. */
    PROCESS,

    /** Prepared write: queued in the controller until EXECUTE. Our protocol does not use long
     *  writes, so we answer `GATT_REQUEST_NOT_SUPPORTED`.
     *  The previous revision executed such a fragment at once, as a plain
     *  write, so the protocol went through twice and in the wrong order. */
    REJECT_UNSUPPORTED,
}

internal fun preparedWriteDisposition(preparedWrite: Boolean): BleWriteDisposition =
    if (preparedWrite) BleWriteDisposition.REJECT_UNSUPPORTED else BleWriteDisposition.PROCESS

/** `BLE-IDENTITY-CHAR-MTU`: what to do with the link after a failed MTU negotiation. */
internal enum class MtuFailureDisposition {
    /** `mtu` still carries `idLen` bytes in the READ response, so we carry on as usual. */
    PROCEED,

    /** The identity char is guaranteed to be cut at this MTU, so carrying the link on to
     *  `discoverServices()`/`readCharacteristic()` is pointless: it spends two
     *  round-trips on an outcome that is already known here. */
    DISCONNECT,
}

/**
 * `BLE-IDENTITY-CHAR-MTU`: the outcome is already known in `onMtuChanged`, not via
 * two callbacks on a truncated `onCharacteristicRead`. We compute it here, with a
 * direct function rather than only a log line, so the behaviour is checkable by a test.
 */
internal fun mtuFailureDisposition(mtu: Int, idLen: Int): MtuFailureDisposition =
    if (BleRadioManager.maxReadPayload(mtu) < idLen) {
        MtuFailureDisposition.DISCONNECT
    } else {
        MtuFailureDisposition.PROCEED
    }

/**
 * Registering the peer in the outgoing routing map AFTER the FSM has recognised
 * the connection as `Authed`. Extracted into its own function for the same reason as
 * the other decisions in this file: the `put` itself cannot be checked on a device,
 * while the question "should we even get here?" has the answer yes
 * (`BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION-GATE-IS-FREE`).
 *
 * The function gates nothing itself: it does what the inline statement
 * `serverDeviceById[peer.toHex()] = device` used to do (an unconditional `put` that
 * evicts the previous entry under this key). The gate lives in the CALLER: before the fix
 * for `SEC-BLE-SYMMETRIC-AUTH`, the caller reached this point having proven only ITS OWN
 * identity (the peripheral answered the central's challenge), while the central's identity,
 * the claimed `peerIdHex`, was not checked at all. It returns the evicted entry (or `null`),
 * so the caller and the tests see the price of the call as a number,
 * not as "fell / did not fall".
 */
internal fun <D : Any> registerAuthedServerPeer(
    peerIdHex: String,
    device: D,
    serverDeviceById: ConcurrentMap<String, D>,
): D? = serverDeviceById.put(peerIdHex, device)

/**
 * Analysis of a disconnect on the server-side (peripheral) leg. Returns the id of the peer
 * whose disconnect must be reported to the core, or `null`.
 *
 * Three backlog lines converge here:
 * * `BLE-PEER-DISCONNECT-UNAUTHENTICATED` — we notify the core only if the peer was
 *   authenticated. The old condition checked `peer != null`, i.e. what the neighbour itself
 *   wrote first with an `ID_LEN`-byte write. An unauthenticated neighbour's disconnect
 *   dropped the victim's live link. The FSM response is read **before**
 *   `forgetPeripheral`, otherwise it has already been erased.
 * * `BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION` — only **its own** pair is removed from the
 *   routing map (two-argument `remove`), otherwise the entry of a peer whose id this
 *   neighbour claimed as its own would go too.
 * * `BLE-MTU-MAPS-NEVER-EVICTED` — `serverMtu` loses the address here; previously there was
 *   no `remove` on any path, and the map grew with a rotating RPA.
 *
 * Generalised over the device type, so that the test can substitute a string for
 * `BluetoothDevice`.
 */
internal fun <D : Any> serverDisconnectCleanup(
    deviceAddr: String,
    device: D,
    auth: BleChallengeStateMachine,
    serverPeerByAddr: MutableMap<String, ByteArray>,
    serverSubscribed: MutableMap<String, Boolean>,
    serverAuthRespSubscribed: MutableMap<String, Boolean>,
    serverMtu: MutableMap<String, Int>,
    serverDeviceById: ConcurrentMap<String, D>,
): ByteArray? {
    val wasAuthed = auth.peripheralIsAuthed(deviceAddr)
    val peer = serverPeerByAddr.remove(deviceAddr)
    serverSubscribed.remove(deviceAddr)
    serverAuthRespSubscribed.remove(deviceAddr)
    serverMtu.remove(deviceAddr)
    auth.forgetPeripheral(deviceAddr)
    if (peer == null || !wasAuthed) return null
    serverDeviceById.remove(peer.bleIdHex(), device)
    return peer
}

/**
 * Analysis of a disconnect on the central leg. Returns the proven peer id (hex), or
 * `null` if the connection never reached `Authed` or never held that peer's slot.
 *
 * `BLE-MTU-MAPS-NEVER-EVICTED` — `pendingMtu` had no `remove` at all.
 * `BLE-CENTRAL-FSM-KEYED-BY-CLAIMED-ID` — the identity is taken from the state of this
 * connection, not from a reverse lookup in a map keyed by the claimed id.
 * TASK-277 — a connection refused by [claimCentralLabel] is authed under a label
 * another link holds; reporting that label down would drop the live link's TX and
 * tell the core the live peer left.
 */
internal fun <G : Any> centralDisconnectCleanup(
    deviceAddr: String,
    gatt: G,
    auth: BleChallengeStateMachine,
    dialing: MutableMap<String, Boolean>,
    pendingChallengeNonce: MutableMap<String, ByteArray>,
    pendingPeerId: MutableMap<String, ByteArray>,
    pendingMtu: MutableMap<String, Int>,
    centralGatts: ConcurrentMap<String, G>,
): String? {
    dialing.remove(deviceAddr)
    pendingChallengeNonce.remove(deviceAddr)
    pendingPeerId.remove(deviceAddr)
    pendingMtu.remove(deviceAddr)
    val peerHex = auth.centralAuthedPeer(deviceAddr)
    auth.forgetCentral(deviceAddr)
    if (peerHex == null || !centralGatts.remove(peerHex, gatt)) return null
    return peerHex
}

/**
 * TASK-277: take the central slot for [peerHex], the label the peripheral presented.
 * The label is not ours to mint, so a second connection presenting a label overheard
 * on the air must not take the slot of the link that holds it: the first holder
 * stays, and `false` tells the caller to drop the newcomer.
 *
 * TASK-493 (Android twin of TASK-488): nor a label our GATT server minted for a
 * connected central ([serverLabels], device address → label). A central reads it in
 * the clear, so a device nearby can present it on its own IDENTITY; one label, one
 * connection, so `blePeerDisconnected` names only the link that ends. The reverse
 * order needs no check: the server mints from `SecureRandom` ([mintLinkLabel]), so
 * nobody can make it mint a label a central link already holds.
 */
internal fun <G : Any> claimCentralLabel(
    centralGatts: ConcurrentMap<String, G>,
    serverLabels: Map<String, ByteArray>,
    peerHex: String,
    gatt: G,
): Boolean {
    if (serverLabels.values.any { it.bleIdHex() == peerHex }) return false
    val holder = centralGatts.putIfAbsent(peerHex, gatt)
    return holder == null || holder === gatt
}

/**
 * TASK-635: whether the IDENTITY label just read is already held — by another live
 * central link, or as a label our server gave out — asked at the IDENTITY read,
 * before any handshake step, the way the PC asks (TASK-476). The peer's server keys
 * the label by our address, so the same label on a new connection is the same phone
 * under another address. [claimCentralLabel] asked only after the challenge, and the
 * challenge itself resets the peer's state for our address (`OUT_OF_ORDER`), which
 * took the working link down (field round 2026-11-29). Claims nothing; the claim
 * after the proof stays, for a race between two connections.
 */
internal fun <G : Any> centralLabelHeldElsewhere(
    centralGatts: Map<String, G>,
    serverLabels: Map<String, ByteArray>,
    peerHex: String,
    gatt: G,
): Boolean {
    if (serverLabels.values.any { it.bleIdHex() == peerHex }) return true
    val holder = centralGatts[peerHex]
    return holder != null && holder !== gatt
}

/**
 * TASK-461: how a write request to the GATT server is answered — [status] for the ATT
 * response — and what runs once it is sent ([after]: a notify, a disconnect, a report
 * to the core).
 */
internal class WriteReply(val status: Int, val after: () -> Unit = {})

/**
 * TASK-461: answer the write first, then act on it. A notify issued before the write
 * response reaches an Android central while its write is still in flight: AOSP
 * `BluetoothGatt` clears its busy flag only on `onCharacteristicWrite`, so a 0.0.17
 * central that writes the proof straight from `onCharacteristicChanged` is refused,
 * and this side waits for a proof that never comes.
 */
internal fun answerThenAct(reply: WriteReply, responseNeeded: Boolean, respond: (status: Int) -> Unit) {
    if (responseNeeded) respond(reply.status)
    reply.after()
}

/**
 * TASK-461: the ATT status of a handshake write: success when the step was taken, a
 * write error when it was refused, so that a central reading the status does not
 * announce a link this side is dropping. "Write not permitted", not "insufficient
 * authentication": the latter makes an Android central start bonding.
 */
internal fun handshakeWriteStatus(accepted: Boolean): Int =
    if (accepted) BluetoothGatt.GATT_SUCCESS else BluetoothGatt.GATT_WRITE_NOT_PERMITTED

/**
 * TASK-461: the peer a TX notification on the central leg is ingested for, or `null`.
 * `Authed` alone is not enough: TASK-277 lets a peripheral replaying an overheard
 * label reach `Authed` and then refuses it the slot ([claimCentralLabel]); until the
 * slot is this connection's, its data would be fed into the live peer's stream.
 */
internal fun <G : Any> centralIngressPeer(
    authedPeer: String?,
    centralGatts: Map<String, G>,
    gatt: G,
): String? = authedPeer?.takeIf { centralGatts[it] === gatt }

/**
 * TASK-461: whether the peripheral leg reports a central to the core now. Only once
 * the link carries data both ways — the central is authenticated AND subscribed to
 * TX — as the desktop peripheral does; otherwise the node routes to a central this
 * side cannot notify (a 0.0.17 central never gets its TX CCCD through).
 */
internal fun peripheralAnnounceDue(authed: Boolean, txSubscribed: Boolean, announced: Boolean): Boolean =
    authed && txSubscribed && !announced

/**
 * TASK-473: the peers a radio stop reports down to the core, each taken out of the map
 * the disconnect callbacks read, so a callback that still lands reports nothing: a
 * central once the core heard of it ([peripheralAnnounceDue]), a peripheral once its
 * link holds the label's slot ([claimCentralLabel]).
 */
internal fun <G : Any> takePeersDownOnStop(
    serverAnnounced: MutableSet<String>,
    serverPeerByAddr: Map<String, ByteArray>,
    centralGatts: ConcurrentMap<String, G>,
): List<ByteArray> {
    val server = serverAnnounced.toList().mapNotNull { addr ->
        serverPeerByAddr[addr]?.takeIf { serverAnnounced.remove(addr) }
    }
    val central = centralGatts.entries.toList().mapNotNull { (hex, gatt) ->
        hex.bleIdBytes()?.takeIf { centralGatts.remove(hex, gatt) }
    }
    return server + central
}

/** The inverse of [bleIdHex]; `null` for a string that is not hex of whole bytes. */
internal fun String.bleIdBytes(): ByteArray? =
    if (length % 2 != 0) null else runCatching { chunked(2).map { it.toInt(16).toByte() }.toByteArray() }.getOrNull()

/** TASK-832: what a central does when discovery finds no Min Identity-char. */
internal enum class MissingServiceStep {
    /** Drop the stack's cached table of the peer and discover again on the same link. */
    REFRESH_AND_REDISCOVER,

    /** The peer's own table lacks the service: disconnect and pause its dials ([MissingServiceBackoff]). */
    DISCONNECT_AND_BACK_OFF,
}

/**
 * TASK-832: the first miss on a link may be the Android GATT cache, not the
 * peer: the phone run of 2026-12-18 had every verdict 2–29 ms after the MTU
 * exchange, under one ATT round trip, so no discovery went on air. Asked
 * again once per link ([refreshTaken]: the stack accepted the refresh), and
 * a miss after that is the peer's.
 */
internal fun missingServiceStep(refreshedOnThisLink: Boolean, refreshTaken: Boolean): MissingServiceStep =
    if (!refreshedOnThisLink && refreshTaken) {
        MissingServiceStep.REFRESH_AND_REDISCOVER
    } else {
        MissingServiceStep.DISCONNECT_AND_BACK_OFF
    }

/**
 * TASK-867: an AUTH_RESPONSE on a link whose peripheral already proved itself: nobody
 * asked for it, the state did not change, and the link is left alone. Cutting it lost
 * a working link and began a redial storm, 3 times of 3 on the stand (2026-12-23).
 */
internal fun unaskedAnswer(answer: BleChallengeStateMachine.AuthResult.Reject): Boolean =
    answer.reason == BleChallengeStateMachine.RejectReason.OUT_OF_ORDER &&
        answer.state == BleChallengeStateMachine.StateName.AUTHED

/**
 * TASK-832: dials to a peer whose service is missing pause, [baseMs] after
 * the first miss and twice as long after each miss in a row, up to [capMs];
 * the peer is never cut off for good. A found service ([found]) clears it.
 * Without it the scan redialled such a peer every ~6.5 s (344 dials in 26
 * minutes of the 2026-12-18 run), each an ACL and a GATT client on the air.
 * TASK-867: a second instance does the same for dials that end short of a finished
 * handshake, whatever the reason; a finished handshake clears it.
 */
internal class MissingServiceBackoff(private val baseMs: Long, private val capMs: Long) {
    private class Miss(val streak: Int, val untilMs: Long)

    private val misses = java.util.concurrent.ConcurrentHashMap<String, Miss>()

    /** Whether the scan may dial [addr] at [nowMs]. */
    fun mayDial(addr: String, nowMs: Long): Boolean = misses[addr]?.let { nowMs >= it.untilMs } ?: true

    /** [addr] was dialled and still had no service, at [nowMs]. */
    fun missed(addr: String, nowMs: Long) {
        misses.compute(addr) { _, prev ->
            val streak = (prev?.streak ?: 0) + 1
            val shift = (streak - 1).coerceAtMost(MAX_DOUBLINGS)
            Miss(streak, nowMs + (baseMs shl shift).coerceAtMost(capMs))
        }
    }

    /** [addr] showed the service: its dials are free again. */
    fun found(addr: String) {
        misses.remove(addr)
    }

    fun clear() = misses.clear()

    private companion object {
        /** More doublings than any cap needs; keeps the shift clear of overflow. */
        const val MAX_DOUBLINGS = 20
    }
}
