// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Test
import uniffi.min_ffi.NodeEvent

/**
 * `GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND`, Kotlin-половина. Активити в
 * `onStop` снимает биндер (`MainActivity.onStop`), подписчик у event-flow
 * исчезает, и всё, что узел прислал за это время, пропадало навсегда —
 * вместе с `GroupMemberAdded`/`GroupMemberRemoved`, из которых UI собирает
 * состав группы.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class EventFanoutTest {

    /**
     * Литерал-трипвайр на сам механизм потери: голый
     * `MutableSharedFlow(replay = 0)` без подписчиков молча выбрасывает
     * эмиты. Тест утверждает ИСПОЛНЕНИЕ пути (три `emit` прошли), а не
     * «не упало»: счёт эмитов сверяется с числом доставленных.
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

        assertEquals("эмитов исполнено", 3, emitted)
        assertEquals("доставлено подписчику, появившемуся после", emptyList<Int>(), seen)
    }

    /**
     * Красно-зелёная пара к трипвайру выше: три события, эмитнутые БЕЗ
     * подписчика, доезжают до подписчика, появившегося после. Число ДО
     * (голый SharedFlow) — 0 из 3, см. тест выше.
     */
    @Test
    fun parkedEventsReachTheSubscriberThatArrivesLater() = runTest {
        val fanout = EventFanout<Int>(backlogCapacity = 256)
        repeat(3) { fanout.emit(it) }
        assertEquals("припарковано до подписки", 3, fanout.parkedCount())

        val seen = mutableListOf<Int>()
        val job = launch { fanout.flow.toList(seen) }
        yield()

        assertEquals("доставлено подписчику", listOf(0, 1, 2), seen)
        assertEquals("парковка слита", 0, fanout.parkedCount())
        assertEquals("выброшено переполнением", 0, fanout.dropped)
        job.cancel()
    }

    /** Живой подписчик получает событие сразу, парковка не копится. */
    @Test
    fun liveSubscriberGetsEventsImmediately() = runTest {
        val fanout = EventFanout<Int>(backlogCapacity = 256)
        val seen = mutableListOf<Int>()
        val job = launch { fanout.flow.toList(seen) }
        yield()

        fanout.emit(7)
        fanout.emit(8)
        yield()

        assertEquals("доставлено живому подписчику", listOf(7, 8), seen)
        assertEquals("парковка не копится", 0, fanout.parkedCount())
        job.cancel()
    }

    /**
     * Переполнение вытесняет САМОЕ СТАРОЕ и считает вытесненное: «0
     * выброшенных» обязано быть отличимо от «счётчика нет».
     */
    @Test
    fun backlogOverflowDropsOldestAndCountsThem() = runTest {
        val fanout = EventFanout<Int>(backlogCapacity = 2)
        repeat(5) { fanout.emit(it) }

        assertEquals("глубина парковки", 2, fanout.parkedCount())
        assertEquals("выброшено переполнением", 3, fanout.dropped)

        val seen = mutableListOf<Int>()
        val job = launch { fanout.flow.toList(seen) }
        yield()

        assertEquals("уцелели самые свежие", listOf(3, 4), seen)
        job.cancel()
    }

    /** An event with a parking key replaces the parked one of that key. */
    @Test
    fun aKeyedEventReplacesTheParkedOneOfItsKey() = runTest {
        val fanout = EventFanout<Int>(backlogCapacity = 4) { if (it >= 10) it % 10 else null }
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
}
