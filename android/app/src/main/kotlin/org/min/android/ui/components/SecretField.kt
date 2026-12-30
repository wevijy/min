// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import org.min.android.R
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews

/**
 * TASK-719 (design audit #15, #16): the one field for a password or a PIN.
 * Full width, as the dialog's buttons under it. A PIN ([digits]) gets the
 * digit keyboard; a password gets an eye that shows what was typed — a
 * 12–20 character password typed blind twice could not be checked.
 *
 * `KEY-MATERIAL-TO-IME-NO-PASSWORD-KEYBOARD`: masking changes only the
 * rendering; the keyboard type is what asks a third-party keyboard for
 * `TYPE_TEXT_VARIATION_PASSWORD`, which turns its learning off. It stays a
 * password type while the text is shown.
 */
@Composable
fun SecretField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    digits: Boolean = false,
    enabled: Boolean = true,
    isError: Boolean = false,
    /** Said under the field. */
    hint: String? = null,
) {
    var shown by remember { mutableStateOf(false) }
    MinTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label) },
        singleLine = true,
        enabled = enabled,
        isError = isError,
        supportingText = hint?.let { { Text(it) } },
        visualTransformation = if (shown) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = if (digits) KeyboardType.NumberPassword else KeyboardType.Password),
        trailingIcon = if (digits) null else {
            {
                IconButton(onClick = { shown = !shown }) {
                    Icon(
                        if (shown) MinIcons.EyeOff else MinIcons.Eye,
                        contentDescription = stringResource(if (shown) R.string.secret_hide else R.string.secret_show),
                    )
                }
            }
        },
        modifier = modifier.fillMaxWidth(),
    )
}

@MinPreviews
@Composable
private fun SecretFieldPreview() {
    MinPreviewSurface {
        SecretField(value = "correct horse", onValueChange = {}, label = stringResource(R.string.recovery_pw_label))
    }
}
