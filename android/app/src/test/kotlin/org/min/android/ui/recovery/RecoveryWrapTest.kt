// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.recovery

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import java.security.GeneralSecurityException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.recovery.RecoverySession
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import uniffi.min_ffi.FfiException

/**
 * TASK-522: setting the recovery password wrapped the device key in a
 * `try/finally` with no `catch`, inside `scope.launch`: a failed wrap left
 * the coroutine and took the app down, and a key that could not be read
 * ended the attempt without a word.
 */
@RunWith(RobolectricTestRunner::class)
class RecoveryWrapTest {

    @get:Rule
    val compose = createComposeRule()

    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    @Test
    fun a_failed_recovery_wrap_is_shown_not_thrown() {
        val dek = ByteArray(32) { 7 }
        val failed = runBlocking {
            sealCurrentDek(
                "correct horse",
                load = { dek },
                wrap = { _, _ -> throw FfiException.InvalidArgument("DEK must be exactly 32 bytes") },
            )
        }
        assertEquals(RecoveryWrap.Failed(R.string.recovery_wrap_failed), failed)
        assertTrue("the key is zeroed after a failed wrap", dek.all { it == 0.toByte() })

        val noKey = runBlocking { sealCurrentDek("correct horse", load = { null }, wrap = { _, _ -> error("unreached") }) }
        assertEquals(RecoveryWrap.Failed(R.string.recovery_key_unavailable), noKey)
        val unreadable = runBlocking {
            sealCurrentDek("correct horse", load = { throw GeneralSecurityException("keystore") }, wrap = { _, _ -> error("unreached") })
        }
        assertEquals(RecoveryWrap.Failed(R.string.recovery_key_unavailable), unreadable)

        val sealed = runBlocking { sealCurrentDek("correct horse", load = { ByteArray(32) { 1 } }, wrap = { _, _ -> byteArrayOf(9) }) }
        assertArrayEquals("control: a wrap that works gives its blob", byteArrayOf(9), (sealed as RecoveryWrap.Sealed).blob)

        compose.setContent {
            MinTheme {
                PasswordSetDialog(
                    title = "",
                    proof = RecoverySession.Proof.NONE,
                    wrongSecret = false,
                    failure = (failed as RecoveryWrap.Failed).notice,
                    onEdit = {},
                    onConfirm = { _, _ -> },
                    onDismiss = {},
                )
            }
        }
        compose.onNodeWithText(str(R.string.recovery_wrap_failed)).assertIsDisplayed()
    }
}
