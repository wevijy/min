// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

/**
 * TASK-662: where a long item opens again — the position it was left at,
 * by key, in memory only. Which file was watched and how far is behavioural
 * data, so nothing here reaches the preferences or any file: the map lives in
 * the process ([MediaViewer]) and is cleared with the rest of the decrypted
 * media (the app lock, logout, restore).
 *
 * A position is kept only when resuming helps: the item is longer than
 * [MIN_LENGTH_MS], the position is past [MIN_POSITION_MS] and more than
 * [MIN_LEFT_MS] is left. Anything else — a short clip, a peek, an item seen
 * to its end — forgets the key, so it opens from the start. At most
 * [capacity] keys, the least recently used one goes first. Not thread-safe:
 * its owner calls it on the main thread.
 */
class ResumePositions(private val capacity: Int = CAPACITY) {

    private val positions = object : LinkedHashMap<String, Long>(capacity, LOAD_FACTOR, /* accessOrder = */ true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Long>?): Boolean = size > capacity
    }

    /** Where [key] opens: the kept position, or 0. */
    fun startOf(key: String): Long = positions[key] ?: 0L

    /** [key] was left at [positionMs] of [durationMs] (`<= 0` while unknown). */
    fun record(key: String, positionMs: Long, durationMs: Long) {
        if (worthResuming(positionMs, durationMs)) positions[key] = positionMs else positions.remove(key)
    }

    fun clear() = positions.clear()

    companion object {
        /** Items this long or shorter always open from the start. */
        const val MIN_LENGTH_MS = 60_000L

        /** A position this early counts as not started. */
        const val MIN_POSITION_MS = 5_000L

        /** With this little left the item counts as seen to its end. */
        const val MIN_LEFT_MS = 10_000L

        /** How many items keep a position (epic TASK-661: about 50). */
        const val CAPACITY = 50

        private const val LOAD_FACTOR = 0.75f

        fun worthResuming(positionMs: Long, durationMs: Long): Boolean =
            durationMs > MIN_LENGTH_MS &&
                positionMs > MIN_POSITION_MS &&
                durationMs - positionMs > MIN_LEFT_MS
    }
}
