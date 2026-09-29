// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import android.content.res.Configuration
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.ui.tooling.preview.Preview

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
