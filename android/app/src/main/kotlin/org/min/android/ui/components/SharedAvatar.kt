// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.animation.AnimatedVisibilityScope
import androidx.compose.animation.BoundsTransform
import androidx.compose.animation.SharedTransitionScope
import androidx.compose.foundation.layout.Box
import androidx.compose.runtime.Composable
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.ContentScale
import org.min.android.ui.theme.MinMotion

/** TASK-658: the shared-element scope around the nav host; null outside it (previews, tests). */
val LocalSharedTransitionScope = staticCompositionLocalOf<SharedTransitionScope?> { null }

/** TASK-658: the nav destination's own enter/exit scope; null where none is provided. */
val LocalNavAnimatedScope = compositionLocalOf<AnimatedVisibilityScope?> { null }

/** The key a contact's avatar travels under between screens. */
fun sharedAvatarKey(peerHashHex: String): String = "avatar:$peerHashHex"

/** The avatar moves and grows on the enter spec, like anything arriving. */
private val AvatarBounds = BoundsTransform { _, _ -> MinMotion.enterSpec() }

/**
 * TASK-658: an avatar that flies between two screens showing the same
 * [key] — the chat header's into the contact's profile and back. The
 * content is scaled to the moving bounds, so a 38 dp avatar grows into a
 * large one instead of being re-laid out mid-flight. Outside a nav host it
 * (or with no [key]) is a plain box.
 */
@Composable
fun SharedAvatar(key: String?, modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    val shared = LocalSharedTransitionScope.current
    val visibility = LocalNavAnimatedScope.current
    val bounds = if (key != null && shared != null && visibility != null) {
        with(shared) {
            Modifier.sharedBounds(
                rememberSharedContentState(key),
                visibility,
                enter = MinMotion.enter(),
                exit = MinMotion.exit(),
                boundsTransform = AvatarBounds,
                resizeMode = SharedTransitionScope.ResizeMode.scaleToBounds(ContentScale.Fit, Alignment.Center),
            )
        }
    } else {
        Modifier
    }
    Box(modifier.then(bounds)) { content() }
}
