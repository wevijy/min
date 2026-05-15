package org.min.android

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.wrapContentSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.ui.Modifier
import uniffi.min_ffi.NodeApi

/**
 * Phase 4b smoke-экран: создаёт NodeApi на filesDir, читает число identity
 * через FFI и выводит «Min · N identities». Tokio Runtime внутри NodeApi на
 * main-thread допустим только для one-shot sync-вызова — в Phase 4d владение
 * NodeApi уедет в MinService.
 */
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val count = NodeApi(filesDir.absolutePath).use { it.identityList().size }
        setContent {
            MaterialTheme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    Text(
                        text = "Min · $count identities",
                        modifier = Modifier.wrapContentSize(),
                    )
                }
            }
        }
    }
}
