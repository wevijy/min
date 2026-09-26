// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Замер единицы 15: одно и то же сообщение в одном и том же чате, меняется
 * только политика собеседника. Величина дискретная (пункт меню есть/нет).
 */
class ForwardPolicyTest {

    /** РУКА «ДО»: политики не существовало — чужое сообщение выносилось. */
    @Test
    fun arm_before_peer_message_could_be_taken_out() {
        assertTrue(saveOutOfChatAllowed(mine = false, peerAskedNoForward = false))
    }

    /** РУКА «ПОСЛЕ»: собеседник попросил — действие недоступно. */
    @Test
    fun arm_after_peer_asked_and_the_action_is_gone() {
        assertFalse(saveOutOfChatAllowed(mine = false, peerAskedNoForward = true))
    }

    /** КОНТРОЛЬ: просьба собеседника не про МОИ сообщения. */
    @Test
    fun control_my_own_message_is_always_mine_to_keep() {
        assertTrue(saveOutOfChatAllowed(mine = true, peerAskedNoForward = true))
        assertTrue(saveOutOfChatAllowed(mine = true, peerAskedNoForward = false))
    }
}
