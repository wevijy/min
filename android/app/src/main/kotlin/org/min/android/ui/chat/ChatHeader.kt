// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.min.android.ui.components.SharedAvatar
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.clickable
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import org.min.android.R
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.MenuCheck
import org.min.android.ui.components.MenuIcon
import org.min.android.ui.components.MinIcons
import org.min.android.ui.nearby.Presence
import uniffi.min_ffi.PeerLink
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.minColors

/**
 * TASK-410, TASK-691: what the line under the peer's name says about the
 * peer — never about this phone (TASK-574, decision 2026-11-26: how
 * this phone is connected is in Settings → Network). The line is always
 * there: an empty one read as "still loading" in the commonest mesh state.
 */
internal sealed interface PeerLine {
    /** A direct neighbour, over [links] (Wi-Fi, Bluetooth; TCP is never named). */
    data class Near(val links: List<PeerLink>) : PeerLine

    /** Heard through a node or over several hops. */
    data object Online : PeerLine

    /** Not heard now; last heard [age] ago. */
    data class Seen(val age: Age) : PeerLine

    /** Not heard now, and never heard as far as this phone knows. */
    data object Away : PeerLine
}

/**
 * TASK-691 (decision 2026-12-12): an unreachable peer reads "online
 * N ago" from [lastHeardMs], the last time this phone heard the peer itself
 * (`ContactActions.peerLastHeardMs`). The last message of the chat is not
 * that time — it may be one's own — so without [lastHeardMs] the line says
 * only "not online".
 */
internal fun peerLine(presence: Presence, lastHeardMs: Long?, nowMs: Long): PeerLine = when (presence) {
    is Presence.Near -> PeerLine.Near(presence.links.filter { it != PeerLink.TCP })
    Presence.Far -> PeerLine.Online
    is Presence.Away -> lastHeardMs?.takeIf { it > 0L }?.let { PeerLine.Seen(ageOf(nowMs - it)) } ?: PeerLine.Away
}

/**
 * FT-QR-STARTCHAT-CRASH: chat header extracted from [ChatScreen]. State
 * stays hoisted in [ChatScreen] — values and callbacks come in here.
 * Extraction lowers the register count of the ChatScreen method below the ART limit of 256.
 */
@Composable
internal fun ChatHeader(
    peerName: String,
    peerPhoto: ByteArray?,
    /** TASK-658: the key the avatar flies into the profile under (`sharedAvatarKey`). */
    avatarKey: String? = null,
    // Unit 12: the Saved chat. No counterpart ⇒ no link status, neither
    // verification, nor a secured session, nor disappearing messages. Showing these
    // elements would promise something nonexistent — the same class that unit 10
    // removed with the `auto` mode.
    isSaved: Boolean,
    peerStatus: String?,
    verified: Boolean,
    /** TASK-410: where the peer is heard. */
    presence: Presence,
    /** TASK-691: when this phone last heard the peer; `null` = never, or not read yet. */
    lastHeardMs: Long? = null,
    isPeerTyping: Boolean,
    /// ONBOARD-PQ-BOUND-NOT-IN-UI: the peer acquaintance state.
    /// `null` — not read yet (first frame), or this is the Saved chat.
    pqBinding: uniffi.min_ffi.PqBinding?,
    ttlSel: Int?,
    ttlMenuOpen: Boolean,
    onTtlMenuOpen: (Boolean) -> Unit,
    onTtlSelect: (Int?) -> Unit,
    muted: Boolean,
    onMutedToggle: () -> Unit,
    // Unit 13: search in this chat. Also present in the Saved chat — notes are searched
    // by exactly the same path as conversations (unit 12 put them into the outbox
    // for exactly this purpose).
    searchOpen: Boolean,
    onSearchToggle: () -> Unit,
    onBack: () -> Unit,
    onVerify: () -> Unit,
    /** TASK-564: the name and avatar open the contact; null in Saved. */
    onOpenProfile: (() -> Unit)? = null,
) {
    val openLabel = stringResource(R.string.chat_open_profile)
    val profileClick = if (onOpenProfile != null) {
        Modifier.clickable(onClickLabel = openLabel, role = Role.Button, onClick = onOpenProfile)
    } else {
        Modifier
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .padding(start = MinSpacing.s12, end = MinSpacing.s12, top = MinSpacing.s8, bottom = MinSpacing.s12),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        IconButton(onClick = onBack, modifier = Modifier.chatTag(ChatElement.BACK)) {
            Icon(MinIcons.Back, stringResource(R.string.nav_back), tint = MaterialTheme.colorScheme.onSurface)
        }
        // The avatar is the same target as the name: one stop for TalkBack.
        Box(modifier = Modifier.then(profileClick).clearAndSetSemantics {}) {
            SharedAvatar(avatarKey) { Avatar(name = peerName, size = 38.dp, photo = peerPhoto) }
        }
        Column(modifier = Modifier.weight(1f).then(profileClick).padding(start = MinSpacing.s12)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    peerName,
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.titleLarge,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false).chatTag(ChatElement.PEER_NAME),
                )
                // The timer left the header for the menu; the clock by the
                // name keeps an active one visible.
                if (ttlSel != null && !isSaved) {
                    Icon(
                        MinIcons.Clock,
                        stringResource(R.string.chat_ephemeral),
                        tint = MaterialTheme.minColors.text2,
                        modifier = Modifier.padding(start = MinSpacing.s8).size(16.dp).chatTag(ChatElement.EPHEMERAL_CLOCK),
                    )
                }
                if (verified) {
                    // TASK-719 (design audit №33, decided 2026-12-13): "verified" is the
                    // shield; the double tick means "read" only.
                    Icon(
                        MinIcons.Shield,
                        stringResource(R.string.chat_identity_verified),
                        tint = MaterialTheme.minColors.ok,
                        modifier = Modifier.padding(start = MinSpacing.s8).size(18.dp).chatTag(ChatElement.VERIFIED_MARK),
                    )
                }
            }
            // MSGR-PROFILE: the peer status from the announce (under the name, if set).
            if (!peerStatus.isNullOrBlank() && !isSaved) {
                Text(
                    text = peerStatus,
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.labelMedium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.chatTag(ChatElement.PEER_STATUS),
                )
            }
            // MSGR-TYPING: the "X is typing…" indicator instead of the conn status
            // while the peer is actively typing (8s visibility). Replaces
            // the row, so the header does not grow to three lines.
            if (isSaved) {
                // Neither "online" nor "offline" — there is no link here by construction.
                // The text does NOT repeat the input field label: two identical
                // lines on screen are noise, and there is something of its own to say here.
                Text(
                    text = stringResource(R.string.saved_subtitle),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.labelMedium,
                )
            } else if (isPeerTyping) {
                Text(
                    text = stringResource(R.string.chat_typing),
                    color = MaterialTheme.minColors.okInk,
                    style = MaterialTheme.typography.labelMedium,
                    modifier = Modifier.chatTag(ChatElement.TYPING),
                )
            } else if (pqBinding != null && pqBinding != uniffi.min_ffi.PqBinding.BOUND) {
                // ONBOARD-PQ-BOUND-NOT-IN-UI: while the peer's PQ key has not been fetched,
                // "online/offline" is not the truth the person needs.
                // The node may be reachable, yet the message still will not go out,
                // because we do not yet know the addressee in full. So
                // we REPLACE the link row instead of adding a fourth: the header is
                // three lines anyway, and this is its own rule (see MSGR-TYPING).
                //
                // The two states are kept apart on purpose. CORE_ONLY — "it will
                // pass by itself, we wait for the bundle"; UNKNOWN — "nothing to wait for, we need
                // their
                // announce". Merging them into one would lie in one of the
                // two cases, namely at this fork the person decides
                // whether to wait or to introduce themselves again.
                Text(
                    // TASK-595: CARD_TAKEN is the third — "waiting will not
                    // help, ask for a new link"; the peer itself said that
                    // somebody else used the one this device holds.
                    text = stringResource(
                        when (pqBinding) {
                            uniffi.min_ffi.PqBinding.CORE_ONLY -> R.string.pq_core_only
                            uniffi.min_ffi.PqBinding.CARD_TAKEN -> R.string.pq_card_taken
                            else -> R.string.pq_unknown
                        },
                    ),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.labelMedium,
                    // Two lines: what to do sits at the end of the sentence,
                    // and one line cuts it at font scale 1.3 (360 dp wide).
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.chatTag(ChatElement.KEY_STATE),
                )
            } else {
                PeerLineText(peerLine(presence, lastHeardMs, rememberMinuteClock()))
            }
        }
        IconButton(onClick = onSearchToggle, modifier = Modifier.chatTag(ChatElement.SEARCH)) {
            Icon(
                MinIcons.Search,
                stringResource(R.string.chat_search_cd),
                tint = if (searchOpen) {
                    MaterialTheme.colorScheme.primary
                } else {
                    MaterialTheme.colorScheme.onSurface
                },
            )
        }
        if (!isSaved) Box {
            var moreOpen by remember { mutableStateOf(false) }
            IconButton(onClick = { moreOpen = true }, modifier = Modifier.chatTag(ChatElement.MENU)) {
                Icon(
                    MinIcons.More,
                    stringResource(R.string.chat_menu_cd),
                    tint = MaterialTheme.colorScheme.onSurface,
                )
            }
            // TASK-691 (decision 2026-12-13, question 16): three items,
            // in the design page's order (1.7). "Secure connection" and "Ask
            // for a bug report" moved to the contact's own screen, which the
            // name opens (`VerifyScreen`, "Connection").
            DropdownMenu(expanded = moreOpen, onDismissRequest = { moreOpen = false }) {
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.chat_ephemeral)) },
                    leadingIcon = { MenuIcon(MinIcons.Clock) },
                    trailingIcon = {
                        Text(
                            stringResource(ephemeralLabel(ttlSel)),
                            color = MaterialTheme.minColors.text2,
                            style = MaterialTheme.typography.labelMedium,
                        )
                    },
                    onClick = {
                        moreOpen = false
                        onTtlMenuOpen(true)
                    },
                    modifier = Modifier.chatTag(ChatElement.MENU_EPHEMERAL),
                )
                // MSGR-BLOCK (mute-only): messages still arrive, only the
                // missed-message notification is silenced.
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.chat_mute_notifs)) },
                    leadingIcon = { MenuIcon(MinIcons.BellOff) },
                    trailingIcon = { if (muted) MenuCheck() },
                    onClick = {
                        moreOpen = false
                        onMutedToggle()
                    },
                    modifier = Modifier.chatTag(ChatElement.MENU_MUTE),
                )
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.chat_verify_cd)) },
                    leadingIcon = { MenuIcon(MinIcons.Shield) },
                    onClick = {
                        moreOpen = false
                        onVerify()
                    },
                    modifier = Modifier.chatTag(ChatElement.MENU_VERIFY),
                )
            }
            DropdownMenu(
                expanded = ttlMenuOpen,
                onDismissRequest = { onTtlMenuOpen(false) },
            ) {
                // Honest hint (think-phase A2): not end-to-end
                // enforced — the recipient's client may not delete its copy.
                DropdownMenuItem(
                    text = {
                        Text(
                            stringResource(R.string.chat_ephemeral_hint),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.minColors.text2,
                        )
                    },
                    onClick = {},
                    enabled = false,
                )
                EPHEMERAL_CHOICES.forEach { secs ->
                    DropdownMenuItem(
                        text = { Text(stringResource(ephemeralLabel(secs))) },
                        leadingIcon = {
                            MenuIcon(if (secs == null) MinIcons.X else MinIcons.Clock)
                        },
                        trailingIcon = { if (ttlSel == secs) MenuCheck() },
                        onClick = { onTtlSelect(secs) },
                    )
                }
            }
        }
    }
}

/**
 * TASK-691: the line about the peer. A green dot only where the peer can be
 * reached now; "not online" is the commonest mesh state, said in the quiet
 * tone and without a dot (`min-ui`: no peers is not an error).
 */
@Composable
private fun PeerLineText(line: PeerLine) {
    val reachable = line is PeerLine.Near || line is PeerLine.Online
    val tone = if (reachable) MaterialTheme.minColors.okInk else MaterialTheme.minColors.text2
    val text = when (line) {
        is PeerLine.Near -> line.links.mapNotNull { linkName(it) }
            .takeIf { it.isNotEmpty() }
            ?.joinToString(stringResource(R.string.nearby_label_separator))
            ?.let { stringResource(R.string.chat_peer_near_via, it) }
            ?: stringResource(R.string.chat_peer_near)
        PeerLine.Online -> stringResource(R.string.chat_peer_online)
        is PeerLine.Seen -> stringResource(R.string.chat_peer_seen, ageText(line.age))
        PeerLine.Away -> stringResource(R.string.chat_peer_away)
    }
    Row(
        modifier = Modifier.chatTag(ChatElement.PEER_LINE),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s4),
    ) {
        if (reachable) {
            Box(
                modifier = Modifier
                    .size(6.dp)
                    .clip(CircleShape)
                    .background(tone),
            )
        }
        Text(
            text,
            color = tone,
            style = MaterialTheme.typography.labelMedium,
            // Two lines at font scale 1.3: the header leaves the line ~130 dp.
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/** The name of a link a neighbour is heard on; TCP is a server, never named. */
@Composable
private fun linkName(link: PeerLink): String? = when (link) {
    PeerLink.WIFI -> stringResource(R.string.nearby_link_wifi)
    PeerLink.BLE -> stringResource(R.string.nearby_link_ble)
    PeerLink.TCP -> null
}

/** Timer choices of the chat menu, in seconds; `null` is "off". */
private val EPHEMERAL_CHOICES = listOf(null, 3600, 86400)

private fun ephemeralLabel(secs: Int?): Int = when (secs) {
    null -> R.string.chat_ephemeral_off
    3600 -> R.string.chat_ephemeral_1h
    else -> R.string.chat_ephemeral_1d
}

/** TASK-595: the header of a contact whose link somebody else used first. */
@MinPreviews
@Composable
private fun ChatHeaderCardTakenPreview() {
    MinPreviewSurface {
        ChatHeader(
            peerName = "Boris", peerPhoto = null, isSaved = false, peerStatus = null, verified = false,
            presence = Presence.Away(0L), isPeerTyping = false,
            pqBinding = uniffi.min_ffi.PqBinding.CARD_TAKEN, ttlSel = null, ttlMenuOpen = false,
            onTtlMenuOpen = {}, onTtlSelect = {}, muted = false, onMutedToggle = {},
            searchOpen = false, onSearchToggle = {},
            onBack = {}, onVerify = {}, onOpenProfile = {},
        )
    }
}
