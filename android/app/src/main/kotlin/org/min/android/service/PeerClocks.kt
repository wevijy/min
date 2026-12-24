// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.os.SystemClock
import android.provider.Settings
import androidx.core.content.edit
import kotlin.math.abs
import kotlin.math.roundToInt
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import uniffi.min_ffi.NodeEvent
import uniffi.min_ffi.NodeEventMore

/** TASK-871: the core's `CLOCK_OFF_TOLD_SECS`: from here on the chat says that the clocks differ. */
internal const val CLOCK_OFF_SHOWN_SECS = 30 * 60L

/**
 * TASK-871: the contacts whose clocks differ from this phone's, by how many
 * seconds (ahead: positive). One holder for the service, which hears of them
 * with no screen open, and the chats, which say so. The core tells them all
 * again after a start. Hashes are lower-case hex.
 */
class PeerClocks {
    private val _off = MutableStateFlow<Map<String, Long>>(emptyMap())

    /** Seconds each contact's clock is ahead of this phone's; only those that matter. */
    val off: StateFlow<Map<String, Long>> = _off.asStateFlow()

    /** A node event: a contact's clock differs, or no longer does. */
    fun onEvent(ev: NodeEvent) {
        val more = (ev as? NodeEvent.More)?.event as? NodeEventMore.ContactClock ?: return
        val peer = more.peerHashHex.lowercase()
        _off.update { if (abs(more.offSecs) >= CLOCK_OFF_SHOWN_SECS) it + (peer to more.offSecs) else it - peer }
    }

    /** Another identity is active: the clocks were its contacts'. */
    fun reset() {
        _off.value = emptyMap()
    }
}

/** A stretch of time in one unit, as the chat says it. */
internal data class RoughTime(val unit: RoughUnit, val count: Int)

/** The unit of a [RoughTime]. */
internal enum class RoughUnit { MINUTES, HOURS, DAYS }

/** [secs], of either sign, in the largest unit that still tells: 45 min, 5 h, 3 d. */
internal fun roughTime(secs: Long): RoughTime {
    val minutes = abs(secs) / 60.0
    return when {
        minutes < 59.5 -> RoughTime(RoughUnit.MINUTES, minutes.roundToInt())
        minutes < 47.5 * 60 -> RoughTime(RoughUnit.HOURS, (minutes / 60).roundToInt())
        else -> RoughTime(RoughUnit.DAYS, (minutes / (24 * 60)).roundToInt())
    }
}

/**
 * TASK-871: notices that this phone's clock was set, by hand or by the
 * network, and tells the node by how much: its contacts are found by their
 * own clocks and seek it by the old one. A time zone moves no clock and is
 * nothing here.
 *
 * The clock is compared with the time since boot, which nobody sets
 * ([elapsedMs]); what was seen last is kept in [prefs], so a change made
 * while Min was not running is noticed at the next start. Not across a
 * reboot: the time since boot starts over there.
 */
internal class OwnClockWatch(
    private val prefs: SharedPreferences,
    private val bootCount: () -> Int,
    private val wallMs: () -> Long = System::currentTimeMillis,
    private val elapsedMs: () -> Long = SystemClock::elapsedRealtime,
) {
    private val turn = Mutex()

    /** Compares, and [tell]s the node a change in seconds; one it did not take is told next time. */
    suspend fun check(tell: suspend (Long) -> Unit) = turn.withLock {
        val boot = bootCount()
        val bootedAt = wallMs() - elapsedMs()
        if (prefs.getInt(BOOT, NO_BOOT) == boot) {
            val movedSecs = (bootedAt - prefs.getLong(BOOTED_AT, bootedAt)) / 1_000
            if (abs(movedSecs) < SET_SECS) return@withLock
            tell(movedSecs)
        }
        prefs.edit {
            putInt(BOOT, boot)
            putLong(BOOTED_AT, bootedAt)
        }
    }

    companion object {
        private const val BOOT = "own_clock.boot"
        private const val BOOTED_AT = "own_clock.booted_at_ms"
        private const val NO_BOOT = -1

        /** Less than this is the crystal's drift put right, not a clock set. */
        private const val SET_SECS = 60L

        /** The watch of this phone. */
        fun of(context: Context, prefs: SharedPreferences) = OwnClockWatch(
            prefs,
            bootCount = { Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, 0) },
        )
    }
}

/** TASK-871: hears that the clock was set while the service runs. */
internal class ClockSetReceiver(private val onSet: () -> Unit) : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_TIME_CHANGED) onSet()
    }
}
