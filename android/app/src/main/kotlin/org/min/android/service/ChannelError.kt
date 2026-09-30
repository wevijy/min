// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import androidx.annotation.StringRes

/**
 * Why the last channel action failed.
 *
 * TASK-190: a single raw-text error was shown on every channel screen and
 * on the discovery screen, whichever channel failed. The error now names
 * the channel it concerns ([channelHex], `null` for an action not tied to
 * one channel, such as creating a channel) and carries a string resource;
 * the core's reason goes to the log.
 */
data class ChannelError(val channelHex: String?, @StringRes val message: Int)

/** The message to show on the screen of [channelHex] (`null` = the discovery screen). */
@StringRes
fun ChannelError?.messageFor(channelHex: String?): Int? =
    this?.takeIf { it.channelHex == channelHex }?.message
