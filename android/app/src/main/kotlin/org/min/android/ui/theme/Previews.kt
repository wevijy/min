// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import android.content.res.Configuration
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.tooling.preview.PreviewParameterProvider

/**
 * Preview matrix every UI component gets: light, dark, and both at font scale 1.3.
 * Roborazzi turns each variant into a JVM screenshot (`scripts/ui-snapshot.sh`).
 */
@Preview(name = "light", widthDp = 360, uiMode = Configuration.UI_MODE_NIGHT_NO)
@Preview(name = "dark", widthDp = 360, uiMode = Configuration.UI_MODE_NIGHT_YES)
@Preview(name = "light-font1.3", widthDp = 360, fontScale = 1.3f, uiMode = Configuration.UI_MODE_NIGHT_NO)
@Preview(name = "dark-font1.3", widthDp = 360, fontScale = 1.3f, uiMode = Configuration.UI_MODE_NIGHT_YES)
annotation class MinPreviews

/** Wraps preview content in [MinTheme] on the theme background, following the preview's uiMode. */
@Composable
fun MinPreviewSurface(content: @Composable () -> Unit) {
    MinTheme(useDarkTheme = isSystemInDarkTheme()) {
        Surface(color = MaterialTheme.colorScheme.background, content = content)
    }
}

/**
 * TASK-560: one line of user text along the "break it" axes of
 * `ux-ui/references/states-and-feedback.md` — empty, one word, an unbroken
 * string, emoji with skin tones and a ZWJ family, RTL mixed with Latin, and
 * a long sentence. A preview taking it renders once per value.
 */
class LongTextProvider : PreviewParameterProvider<String> {
    override val values: Sequence<String> = sequenceOf(
        "",
        "Ok",
        "Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "\uD83C\uDF89 Встречаемся у метро \uD83D\uDC4B\uD83C\uDFFD \uD83D\uDC69\u200D\uD83D\uDC69\u200D\uD83D\uDC67",
        "\u05E9\u05DC\u05D5\u05DD Anna, see you at 18:00 \u0645\u0631\u062D\u0628\u0627",
        "A very long message that goes on the way people write when they have something to tell " +
            "and no hurry at all, and it wraps over several lines of the screen",
    )
}
