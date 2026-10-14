// SPDX-License-Identifier: Apache-2.0
package org.min.android.policy

/**
 * TASK-346: whether the peer's announce sends it our screen policy again.
 *
 * The policy goes when the chat opens (SCRSEC-2 A); that send is dropped
 * when there is no path to the peer yet, so the peer's announce, which
 * brings the path, sends it again. Once is enough: the send after the
 * announce had the path. Before this, every announce of the open chat's
 * peer sent the policy, and every announce arrived twice (TASK-343): two
 * policy packets per announce for as long as the chat stayed open.
 *
 * @param announcedPeer the peer whose announce arrived
 * @param activeChatPeer the peer of the open 1:1 chat, if any
 * @param resentSinceOpen the policy already went again on an announce since the chat opened
 */
fun screenPolicyResendDue(
    announcedPeer: String,
    activeChatPeer: String?,
    resentSinceOpen: Boolean,
): Boolean = announcedPeer == activeChatPeer && !resentSinceOpen
