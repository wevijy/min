// SPDX-License-Identifier: Apache-2.0
package org.min.android

/**
 * TASK-154: channels hidden on this device — the "intrusive channel" measure
 * of the anti-spam MVP (`plans/channel-discovery.md` §7). Local only: the
 * channel owner learns nothing.
 *
 * One csv value under [KEY], as in [ChatPinStore]: [SealingContactPrefs]
 * seals values but not key names, so a key per channel would list the
 * hidden channels in `min_prefs.xml`.
 */
class ChannelHideStore(private val prefs: ContactPrefs) {

    /** Hidden channel addresses (hex). */
    fun hidden(): Set<String> =
        prefs.getString(KEY)
            ?.split(SEP)
            ?.filter { it.isNotBlank() }
            ?.toSet()
            .orEmpty()

    /** Hide or show [channelHex]; an empty set removes the key. */
    fun setHidden(channelHex: String, hidden: Boolean) {
        val next = if (hidden) hidden() + channelHex else hidden() - channelHex
        if (next.isEmpty()) {
            prefs.remove(KEY)
        } else {
            prefs.putString(KEY, next.joinToString(SEP))
        }
    }

    private companion object {
        const val KEY = "channels.hidden"
        const val SEP = ","
    }
}
