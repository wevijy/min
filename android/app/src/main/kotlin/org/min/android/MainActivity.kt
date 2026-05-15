package org.min.android

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import org.min.android.navigation.MinNavGraph
import org.min.android.ui.theme.MinTheme

/**
 * Единственная Activity. Читает флаг онбординга для стартового маршрута;
 * NodeApi не трогает напрямую — им владеет app-scoped singleton (MinApp),
 * ViewModel'и используют его. БЕЗ `.use{}` (lifetime = process, см. MinApp).
 */
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val onboarded = MinApp.from(this).isOnboarded
        setContent {
            MinTheme {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    val started = remember { onboarded }
                    MinNavGraph(isOnboarded = started)
                }
            }
        }
    }
}
