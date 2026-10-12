// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

/**
 * At most [n] UTF-16 units of the string, never half a surrogate pair.
 * `String.take` cuts units, so an emoji across the cap left an unpaired
 * surrogate, which UniFFI hands Rust as U+FFFD (TASK-306 CODE-7).
 */
fun String.takeWithoutSplitting(n: Int): String {
    val cut = take(n)
    return if (cut.length < length && cut.lastOrNull()?.isHighSurrogate() == true) {
        cut.dropLast(1)
    } else {
        cut
    }
}
