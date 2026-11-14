// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.widget.Toast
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
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import org.min.android.node.ConnStatus
import org.min.android.R
import org.min.android.ui.about.BugReportHost
import org.min.android.ui.about.BugReportRequest
import org.min.android.ui.about.PairCode
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.MenuCheck
import org.min.android.ui.components.MenuIcon
import org.min.android.ui.components.MinIcons
import org.min.android.ui.nearby.Presence
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.minColors
import kotlinx.coroutines.launch

/**
 * TASK-410: the status line under the peer's name. A peer heard nearby or a
 * contact heard through the network says where it is; otherwise the line
 * says how this phone is connected.
 */
internal fun chatStatusRes(conn: ConnStatus, presence: Presence): Int = when (presence) {
    is Presence.Near -> R.string.nearby_presence_near
    Presence.Far -> R.string.nearby_presence_far
    is Presence.Away -> when (conn) {
        ConnStatus.CONNECTED -> R.string.chat_conn_online
        ConnStatus.CONNECTING -> R.string.chat_conn_connecting
        ConnStatus.OFFLINE -> R.string.chat_conn_offline
    }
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
    // Unit 12: the Saved chat. No counterpart ⇒ no link status, neither
    // verification, nor a secured session, nor disappearing messages. Showing these
    // elements would promise something nonexistent — the same class that unit 10
    // removed with the `auto` mode.
    isSaved: Boolean,
    peerStatus: String?,
    verified: Boolean,
    conn: ConnStatus,
    /** TASK-410: where the peer is heard; [Presence.Away] shows the link status. */
    presence: Presence,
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
    secureEstablished: Boolean,
    securePending: Boolean,
    // Unit 13: search in this chat. Also present in the Saved chat — notes are searched
    // by exactly the same path as conversations (unit 12 put them into the outbox
    // for exactly this purpose).
    searchOpen: Boolean,
    onSearchToggle: () -> Unit,
    onBack: () -> Unit,
    onVerify: () -> Unit,
    onEstablishSecure: () -> Unit,
    /** TASK-361: ask the peer for a pair bug report; the pair code, or null. */
    onAskBugReport: suspend () -> PairCode?,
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
            .padding(start = 12.dp, end = 12.dp, top = 8.dp, bottom = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        IconButton(onClick = onBack) {
            Icon(MinIcons.Back, stringResource(R.string.nav_back), tint = MaterialTheme.colorScheme.onSurface)
        }
        // The avatar is the same target as the name: one stop for TalkBack.
        Box(modifier = Modifier.then(profileClick).clearAndSetSemantics {}) {
            Avatar(name = peerName, size = 38.dp, photo = peerPhoto)
        }
        Column(modifier = Modifier.weight(1f).then(profileClick).padding(start = 10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    peerName,
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.titleLarge,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false),
                )
                // The timer left the header for the menu; the clock by the
                // name keeps an active one visible.
                if (ttlSel != null && !isSaved) {
                    Icon(
                        MinIcons.Clock,
                        stringResource(R.string.chat_ephemeral),
                        tint = MaterialTheme.minColors.text2,
                        modifier = Modifier.padding(start = 6.dp).size(16.dp),
                    )
                }
                if (verified) {
                    Icon(
                        MinIcons.Check2,
                        stringResource(R.string.chat_identity_verified),
                        tint = MaterialTheme.minColors.ok,
                        modifier = Modifier.padding(start = 6.dp).size(18.dp),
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
                )
            } else {
                val statusColor = when (if (presence is Presence.Away) conn else ConnStatus.CONNECTED) {
                    ConnStatus.CONNECTED -> MaterialTheme.minColors.okInk
                    ConnStatus.CONNECTING -> MaterialTheme.minColors.text2
                    // TASK-559: a peer out of reach is normal in a mesh, not an error.
                    ConnStatus.OFFLINE -> MaterialTheme.minColors.text2
                }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .size(6.dp)
                            .clip(CircleShape)
                            .background(statusColor),
                    )
                    Text(
                        stringResource(chatStatusRes(conn, presence)),
                        color = statusColor,
                        style = MaterialTheme.typography.labelMedium,
                    )
                }
            }
        }
        IconButton(onClick = onSearchToggle) {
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
            var bugReport by remember { mutableStateOf<BugReportRequest?>(null) }
            val scope = rememberCoroutineScope()
            val ctx = LocalContext.current
            BugReportHost(bugReport, onDone = { bugReport = null })
            IconButton(onClick = { moreOpen = true }) {
                Icon(
                    MinIcons.More,
                    stringResource(R.string.chat_menu_cd),
                    tint = MaterialTheme.colorScheme.onSurface,
                )
            }
            // One menu for what used to be three header buttons (timer,
            // shield, lock), in the prototype's order.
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
                )
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.chat_verify_cd)) },
                    leadingIcon = { MenuIcon(MinIcons.Shield) },
                    onClick = {
                        moreOpen = false
                        onVerify()
                    },
                )
                // A-S4d: tap starts EstablishSecureSession; there is no
                // "disable secure" — after PQ-BODY-1 P1b the 1-1 body goes
                // through MLS without an opportunistic fallback (fail-closed).
                // The check follows the real session, not a local toggle.
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.chat_secure_session)) },
                    leadingIcon = { MenuIcon(MinIcons.Lock) },
                    trailingIcon = { if (secureEstablished) MenuCheck() },
                    enabled = !securePending,
                    onClick = {
                        moreOpen = false
                        onEstablishSecure()
                    },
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
                )
                // TASK-361: the peer gets a code and a prompt; our own report
                // opens under the same code, so the two name common peers alike.
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.chat_ask_bug_report)) },
                    leadingIcon = { MenuIcon(MinIcons.Info) },
                    onClick = {
                        moreOpen = false
                        scope.launch {
                            val pair = onAskBugReport()
                            if (pair != null) {
                                bugReport = BugReportRequest(pair)
                            } else {
                                Toast.makeText(ctx, R.string.chat_ask_bug_report_failed, Toast.LENGTH_LONG).show()
                            }
                        }
                    },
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
            conn = ConnStatus.OFFLINE, presence = Presence.Away(0L), isPeerTyping = false,
            pqBinding = uniffi.min_ffi.PqBinding.CARD_TAKEN, ttlSel = null, ttlMenuOpen = false,
            onTtlMenuOpen = {}, onTtlSelect = {}, muted = false, onMutedToggle = {},
            secureEstablished = false, securePending = false, searchOpen = false, onSearchToggle = {},
            onBack = {}, onVerify = {}, onEstablishSecure = {}, onAskBugReport = { null }, onOpenProfile = {},
        )
    }
}
