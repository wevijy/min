// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.input.VisualTransformation
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Arrangement

/**
 * TASK-803 (decided 2026-12-16: square fields "look like 2010"): the one text
 * field of Min's forms — Material's outlined field in the rounded shape of
 * the chat's input ([MinShapes.inputField]). Screens take this, not
 * `OutlinedTextField`, so the shape has one owner; `TextFieldShapePolicyTest`
 * fails on a field that bypasses it. The parameters are the outlined
 * field's, passed through unchanged.
 */
@Composable
fun MinTextField(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    readOnly: Boolean = false,
    textStyle: TextStyle = LocalTextStyle.current,
    label: @Composable (() -> Unit)? = null,
    placeholder: @Composable (() -> Unit)? = null,
    leadingIcon: @Composable (() -> Unit)? = null,
    trailingIcon: @Composable (() -> Unit)? = null,
    supportingText: @Composable (() -> Unit)? = null,
    isError: Boolean = false,
    visualTransformation: VisualTransformation = VisualTransformation.None,
    keyboardOptions: KeyboardOptions = KeyboardOptions.Default,
    keyboardActions: KeyboardActions = KeyboardActions.Default,
    singleLine: Boolean = false,
    maxLines: Int = if (singleLine) 1 else Int.MAX_VALUE,
    minLines: Int = 1,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        modifier = modifier,
        enabled = enabled,
        readOnly = readOnly,
        textStyle = textStyle,
        label = label,
        placeholder = placeholder,
        leadingIcon = leadingIcon,
        trailingIcon = trailingIcon,
        supportingText = supportingText,
        isError = isError,
        visualTransformation = visualTransformation,
        keyboardOptions = keyboardOptions,
        keyboardActions = keyboardActions,
        singleLine = singleLine,
        maxLines = maxLines,
        minLines = minLines,
        shape = MinShapes.inputField,
    )
}

@MinPreviews
@Composable
private fun MinTextFieldPreview() {
    MinPreviewSurface {
        Column(verticalArrangement = Arrangement.spacedBy(MinSpacing.s12)) {
            var name by remember { mutableStateOf("Саша") }
            MinTextField(value = name, onValueChange = { name = it }, label = { Text("Your name") }, singleLine = true)
            MinTextField(value = "", onValueChange = {}, placeholder = { Text("Check word") }, singleLine = true)
            MinTextField(
                value = "12",
                onValueChange = {},
                label = { Text("MB per day") },
                isError = true,
                supportingText = { Text("Enter a number") },
                singleLine = true,
            )
        }
    }
}
