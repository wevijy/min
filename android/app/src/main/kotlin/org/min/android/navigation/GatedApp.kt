// SPDX-License-Identifier: Apache-2.0
package org.min.android.navigation

import androidx.compose.runtime.Composable
import androidx.navigation.NavHostController
import androidx.navigation.compose.rememberNavController

/**
 * TASK-553: the app behind its gates. While [gate] (the lock, the recovery
 * password screen or, TASK-579, the Bluetooth one) is set it replaces the app's composition, so nothing
 * decrypted stays drawn under it; the [NavHostController] handed to [app] is
 * held here, above the gate, so the back stack outlives it and the user comes
 * back to the screen they left. The screen reads its draft from the store.
 */
@Composable
fun GatedApp(gate: (@Composable () -> Unit)?, app: @Composable (NavHostController) -> Unit) {
    val navController = rememberNavController()
    if (gate != null) gate() else app(navController)
}
