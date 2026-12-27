// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-887: after a restart of Min the stack hands the new GATT server the
 * connection the previous process had. It says nothing, and for as long as it is
 * held the neighbour is not dialled.
 */
class InheritedLinksTest {
    private val redmi = "AA:BB:CC:DD:EE:01"

    @Test
    fun a_silent_connection_from_before_the_start_is_given_up() {
        val links = InheritedLinks(windowMs = 1_000)
        links.serverOpened(nowMs = 50_000)
        assertTrue(links.onConnected(redmi, nowMs = 50_003))
        assertTrue(links.takeSilent(redmi))
        assertFalse("given up once", links.takeSilent(redmi))
    }

    /** TASK-894: each report replaces the connection's queue, and the wait of the first goes with it. */
    @Test
    fun an_inherited_connection_reported_twice_is_waited_for_again() {
        val links = InheritedLinks(windowMs = 1_000)
        links.serverOpened(0)
        assertTrue(links.onConnected("a", 5))
        assertTrue("the second report starts a wait of its own", links.onConnected("a", 10))
        assertTrue(links.takeSilent("a"))
        assertFalse("given up once", links.takeSilent("a"))
    }

    @Test
    fun a_connection_that_spoke_is_kept() {
        val links = InheritedLinks(windowMs = 1_000)
        links.serverOpened(nowMs = 50_000)
        links.onConnected(redmi, nowMs = 50_003)
        links.onRequest(redmi)
        assertFalse(links.takeSilent(redmi))
    }

    @Test
    fun a_connection_made_later_waits_for_the_usual_limit() {
        val links = InheritedLinks(windowMs = 1_000)
        links.serverOpened(nowMs = 50_000)
        assertFalse(links.onConnected(redmi, nowMs = 51_001))
        assertFalse(links.takeSilent(redmi))
    }

    @Test
    fun a_connection_that_ended_and_came_again_is_a_new_one() {
        val links = InheritedLinks(windowMs = 1_000)
        links.serverOpened(nowMs = 50_000)
        links.onConnected(redmi, nowMs = 50_003)
        links.gone(redmi)
        assertFalse(links.onConnected(redmi, nowMs = 51_500))
        assertFalse(links.takeSilent(redmi))
    }

    /** TASK-894: the peer writes to the process that is gone; nothing it says will be a proof. */
    @Test
    fun data_with_no_label_on_a_connection_from_before_the_start_is_for_the_dead_process() {
        val links = InheritedLinks(windowMs = 1_000)
        links.serverOpened(nowMs = 50_000)
        links.onConnected(redmi, nowMs = 50_003)
        assertTrue(links.takeStaleOnData(redmi, labelSeen = false))
        assertFalse("given up once", links.takeStaleOnData(redmi, labelSeen = false))
    }

    @Test
    fun data_before_the_proof_of_a_handshake_under_way_drops_nothing() {
        val links = InheritedLinks(windowMs = 1_000)
        links.serverOpened(nowMs = 50_000)
        links.onConnected(redmi, nowMs = 50_003)
        assertFalse(links.takeStaleOnData(redmi, labelSeen = true))
        links.onRequest(redmi)
        assertFalse("it asked for something", links.takeStaleOnData(redmi, labelSeen = false))
        assertFalse("made later", links.takeStaleOnData("AA:BB:CC:DD:EE:02", labelSeen = false))
    }
}
