// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Test
import uniffi.min_ffi.NodeEvent
import uniffi.min_ffi.PeerLink
import uniffi.min_ffi.ReactionSide

/**
 * `GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND`, the Kotlin half. The activity in
 * `onStop` drops the binder (`MainActivity.onStop`), the subscriber to the event flow
 * disappears, and everything the node sent in the meantime was lost for good —
 * together with `GroupMemberAdded` / `GroupMemberRemoved`, from which the UI assembles
 * the group's membership.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class EventFanoutTest {

    /**
     * A literal tripwire on the loss mechanism itself: a bare
     * `MutableSharedFlow(replay = 0)` with no subscribers silently discards
     * the emits. The test asserts that the path was EXECUTED (three `emit`s went through), not
     * "did not fall": the emit count is checked against the number delivered.
     */
    @Test
    fun rawSharedFlowWithoutSubscriberLosesEverything() = runTest {
        val shared = MutableSharedFlow<Int>(replay = 0, extraBufferCapacity = 256)
        var emitted = 0
        repeat(3) { shared.emit(it); emitted++ }

        val seen = mutableListOf<Int>()
        val job = launch { shared.toList(seen) }
        yield()
        job.cancel()

        assertEquals("emits performed", 3, emitted)
        assertEquals("delivered to a subscriber that appeared later", emptyList<Int>(), seen)
    }

    /**
     * The red-green pair to the tripwire above: three events emitted WITHOUT
     * a subscriber reach a subscriber that appeared later. The count BEFORE
     * (a bare SharedFlow) is 0 of 3, see the test above.
     */
    @Test
    fun parkedEventsReachTheSubscriberThatArrivesLater() = runTest {
        val fanout = EventFanout<Int>(backlogCapacity = 256)
        repeat(3) { fanout.emit(it) }
        assertEquals("parked before subscription", 3, fanout.parkedCount())

        val seen = mutableListOf<Int>()
        val job = launch { fanout.flow.toList(seen) }
        yield()

        assertEquals("delivered to the subscriber", listOf(0, 1, 2), seen)
        assertEquals("parking drained", 0, fanout.parkedCount())
        assertEquals("dropped by overflow", 0, fanout.dropped)
        job.cancel()
    }

    /** A live subscriber gets the event at once; the parking does not accumulate. */
    @Test
    fun liveSubscriberGetsEventsImmediately() = runTest {
        val fanout = EventFanout<Int>(backlogCapacity = 256)
        val seen = mutableListOf<Int>()
        val job = launch { fanout.flow.toList(seen) }
        yield()

        fanout.emit(7)
        fanout.emit(8)
        yield()

        assertEquals("delivered to the live subscriber", listOf(7, 8), seen)
        assertEquals("parking does not accumulate", 0, fanout.parkedCount())
        job.cancel()
    }

    /**
     * Overflow evicts the OLDEST and counts the evicted: "0 dropped" must be
     * distinguishable from "there is no counter".
     */
    @Test
    fun backlogOverflowDropsOldestAndCountsThem() = runTest {
        val fanout = EventFanout<Int>(backlogCapacity = 2)
        repeat(5) { fanout.emit(it) }

        assertEquals("parking depth", 2, fanout.parkedCount())
        assertEquals("dropped by overflow", 3, fanout.dropped)

        val seen = mutableListOf<Int>()
        val job = launch { fanout.flow.toList(seen) }
        yield()

        assertEquals("the freshest ones survived", listOf(3, 4), seen)
        job.cancel()
    }

    /** An event with a parking key replaces the parked one of that key. */
    @Test
    fun aKeyedEventReplacesTheParkedOneOfItsKey() = runTest {
        val fanout = EventFanout<Int>(backlogCapacity = 4, coalesceKey = { if (it >= 10) it % 10 else null })
        listOf(1, 11, 2, 21, 31, 12).forEach { fanout.emit(it) }

        val seen = mutableListOf<Int>()
        val job = launch { fanout.flow.toList(seen) }
        yield()

        assertEquals("the last of each key, after the unkeyed", listOf(1, 2, 31, 12), seen)
        assertEquals("nothing evicted", 0, fanout.dropped)
        job.cancel()
    }

    /**
     * TASK-241: a peer may send screen policies and a sender Welcomes without
     * end, and the node turns each into one event. While the app is in the
     * background they used to fill the parking and evict the oldest — a
     * membership event among them. Each now holds one place per peer or
     * sender, the last value.
     */
    @Test
    fun aRemoteFloodDoesNotEvictAMembershipEvent() = runTest {
        val fanout = EventFanout(MinService.EVENT_BACKLOG_CAPACITY, ::parkingKeyOf)
        val added = NodeEvent.GroupMemberAdded("aa", "bb", 2uL)
        fanout.emit(added)
        val flood = 4 * MinService.EVENT_BACKLOG_CAPACITY
        repeat(flood) { i ->
            fanout.emit(NodeEvent.ScreenPolicyReceived("cc", i % 2 == 0, false))
            fanout.emit(NodeEvent.GroupInviteOffered("dd", "ee", "ff", true, i.toUInt()))
        }

        val seen = mutableListOf<NodeEvent>()
        val job = launch { fanout.flow.toList(seen) }
        yield()

        assertEquals(
            listOf(
                added,
                NodeEvent.ScreenPolicyReceived("cc", (flood - 1) % 2 == 0, false),
                NodeEvent.GroupInviteOffered("dd", "ee", "ff", true, (flood - 1).toUInt()),
            ),
            seen,
        )
        assertEquals("nothing evicted", 0, fanout.dropped)
        job.cancel()
    }

    /**
     * TASK-361: a pair bug-report request is a remote event too, and the UI
     * holds one; a flood from many peers parks as one, the last.
     */
    @Test
    fun aPairRequestFloodParksAsOne() = runTest {
        val fanout = EventFanout(MinService.EVENT_BACKLOG_CAPACITY, ::parkingKeyOf)
        val added = NodeEvent.GroupMemberAdded("aa", "bb", 2uL)
        fanout.emit(added)
        var last: NodeEvent? = null
        repeat(4 * MinService.EVENT_BACKLOG_CAPACITY) { i ->
            val ask = NodeEvent.DiagPairRequested("%032x".format(i), ByteArray(16) { i.toByte() })
            fanout.emit(ask)
            last = ask
        }

        val seen = mutableListOf<NodeEvent>()
        val job = launch { fanout.flow.toList(seen) }
        yield()

        assertEquals(2, seen.size)
        assertSame(added, seen[0])
        assertSame(last, seen[1])
        assertEquals("nothing evicted", 0, fanout.dropped)
        job.cancel()
    }

    /**
     * TASK-508 (2): an hour in the background, a message with its edit, ✓✓,
     * reaction and deletion, then more announces than the parking holds
     * (the network sets their pace, and each names another node). The UI
     * applies the content events to its live list and does not read the
     * history again, so they must outlive the announces; an announce is
     * repeated by its node. The positive control: announces were evicted.
     */
    @Test
    fun content_events_survive_a_full_parking() = runTest {
        val fanout = EventFanout(
            MinService.EVENT_BACKLOG_CAPACITY,
            ::parkingKeyOf,
            ::expendableWhenParked,
        )
        val peer = "aa"
        val content = listOf(
            NodeEvent.LxmfReceived(
                sourceHashHex = peer,
                timestampUnix = 1.0,
                title = "",
                content = "hi",
                verified = true,
                replyQuote = null,
                replyTo = null,
                image = null,
                files = emptyList(),
                resourceRhashHex = null,
                viaRelay = false,
                fileIdHex = null,
                fileName = null,
                voice = false,
                receivedAtMs = 1L,
                attachmentsDropped = 0u,
            ),
            NodeEvent.EditApplied(peer, 1.0, "edited", 2L, 1uL),
            NodeEvent.ReadReceiptApplied(peer, 1.0, 1uL),
            NodeEvent.ReactionApplied(peer, 1.0, "+", ReactionSide.THEIRS, 1uL),
            NodeEvent.DeleteApplied(peer, 1.0, 3L, 1uL, false),
        )
        content.forEach { fanout.emit(it) }
        val flood = 2 * MinService.EVENT_BACKLOG_CAPACITY
        repeat(flood) { i ->
            fanout.emit(
                NodeEvent.AnnounceReceived(
                    destinationHashHex = "%048x".format(i),
                    identityHashHex = null,
                    appData = "node-$i",
                    statusText = "",
                    endpoint = null,
                    hops = 1u,
                    heardFrom = "tcp://192.0.2.1:4242",
                    link = PeerLink.TCP,
                ),
            )
        }

        val seen = mutableListOf<NodeEvent>()
        val job = launch { fanout.flow.toList(seen) }
        yield()

        assertEquals(
            "execution proof: announces overflowed the parking",
            flood + content.size - MinService.EVENT_BACKLOG_CAPACITY,
            fanout.dropped,
        )
        assertEquals("content events, in their order", content, seen.filter { it !is NodeEvent.AnnounceReceived })
        assertEquals("the parking stayed full", MinService.EVENT_BACKLOG_CAPACITY, seen.size)
        job.cancel()
    }
}
