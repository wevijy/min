// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.ModalBottomSheetProperties
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.ProvideTextStyle
import androidx.compose.material3.SheetValue
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.SecureFlagPolicy
import org.min.android.ui.theme.minColors

/**
 * Bottom sheet in the prototype's system (`.sheet`, `site/prototype/app.css`):
 * surface, 20 dp top corners, a 36×4 handle, content padded 12 dp at the
 * sides. Opens fully expanded — the sheets here are short. With
 * [dismissible] false the sheet only closes when the caller removes it.
 * [secure] marks a sheet that shows a secret (recovery phrase, backup
 * password): its window gets FLAG_SECURE whatever the activity has.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MinSheet(
    onDismiss: () -> Unit,
    dismissible: Boolean = true,
    secure: Boolean = false,
    content: @Composable ColumnScope.() -> Unit,
) {
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        // The sheet is its own window: FLAG_SECURE of the activity does not
        // cover it, so a secret shown here sets the flag itself (TASK-194).
        properties = ModalBottomSheetProperties(
            securePolicy = if (secure) SecureFlagPolicy.SecureOn else SecureFlagPolicy.Inherit,
        ),
        // A sheet that must be answered (`dismissible = false`) refuses to
        // hide: swipe, scrim tap and back all ask this first.
        sheetState = rememberModalBottomSheetState(
            skipPartiallyExpanded = true,
            confirmValueChange = { dismissible || it != SheetValue.Hidden },
        ),
        shape = RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp),
        containerColor = MaterialTheme.colorScheme.surface,
        dragHandle = { SheetHandle() },
    ) {
        Column(
            modifier = Modifier.padding(start = 12.dp, end = 12.dp, bottom = 22.dp),
            content = content,
        )
    }
}

@Composable
private fun SheetHandle() {
    Box(
        modifier = Modifier
            .padding(top = 12.dp, bottom = 14.dp)
            .size(width = 36.dp, height = 4.dp)
            .clip(RoundedCornerShape(2.dp))
            .background(MaterialTheme.minColors.border),
    )
}

/**
 * One action row of a sheet (prototype `sheetAction` → `.menu-item`):
 * 48 dp tall, 18 dp muted glyph, a destructive action ([stop]) in the stop
 * colour.
 */
@Composable
fun SheetAction(
    icon: ImageVector,
    label: String,
    stop: Boolean = false,
    onClick: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .clip(RoundedCornerShape(6.dp))
            .clickable(onClick = onClick)
            .padding(10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        MenuIcon(icon, stop = stop)
        Text(
            label,
            color = if (stop) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodyLarge,
        )
    }
}

/**
 * A dialog in the prototype's form (`dialog()` in `site/prototype/app.js`):
 * a bottom sheet with a title, a muted body and wide stacked buttons
 * (`.dlg-actions`). The slots mirror M3 `AlertDialog`, so a call site moves
 * over by name; put [DialogPrimaryButton] in [confirmButton] and
 * [DialogGhostButton] in [dismissButton].
 */
@Composable
fun MinDialog(
    onDismissRequest: () -> Unit,
    confirmButton: @Composable () -> Unit,
    dismissButton: (@Composable () -> Unit)? = null,
    title: (@Composable () -> Unit)? = null,
    text: (@Composable () -> Unit)? = null,
    dismissible: Boolean = true,
    secure: Boolean = false,
) {
    MinSheet(onDismiss = onDismissRequest, dismissible = dismissible, secure = secure) {
        if (title != null) {
            Box(modifier = Modifier.padding(start = 8.dp, end = 8.dp, bottom = 10.dp)) {
                ProvideTextStyle(
                    MaterialTheme.typography.titleLarge.copy(
                        fontSize = 18.sp,
                        fontWeight = FontWeight.Bold,
                    ),
                    title,
                )
            }
        }
        if (text != null) {
            Box(modifier = Modifier.padding(start = 8.dp, end = 8.dp, bottom = 14.dp)) {
                CompositionLocalProvider(LocalContentColor provides MaterialTheme.minColors.text2) {
                    ProvideTextStyle(MaterialTheme.typography.bodyMedium, text)
                }
            }
        }
        Column(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            confirmButton()
            dismissButton?.invoke()
        }
    }
}

private val DialogButtonShape = RoundedCornerShape(14.dp)

/**
 * The dialog's main action (`.btn-primary`): full width, 48 dp, accent fill;
 * [stop] fills it with the stop colour for a destructive action.
 */
@Composable
fun DialogPrimaryButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    stop: Boolean = false,
    content: @Composable RowScope.() -> Unit,
) {
    val fill = if (stop) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
    val ink = if (stop) MaterialTheme.colorScheme.onError else MaterialTheme.colorScheme.onPrimary
    Button(
        onClick = onClick,
        modifier = modifier.fillMaxWidth().heightIn(min = 48.dp),
        enabled = enabled,
        shape = DialogButtonShape,
        contentPadding = PaddingValues(14.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = fill,
            contentColor = ink,
            // `.btn-primary[disabled]` is the same button at 40 % opacity.
            disabledContainerColor = fill.copy(alpha = 0.4f),
            disabledContentColor = ink.copy(alpha = 0.4f),
        ),
    ) {
        ProvideTextStyle(MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold)) {
            content()
        }
    }
}

/**
 * The dialog's secondary action (`.btn-ghost.btn-wide`): full width, 48 dp,
 * a 1 dp rule border and muted text; [stop] turns the text to the stop colour.
 */
@Composable
fun DialogGhostButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    stop: Boolean = false,
    content: @Composable RowScope.() -> Unit,
) {
    OutlinedButton(
        onClick = onClick,
        modifier = modifier.fillMaxWidth().heightIn(min = 48.dp),
        enabled = enabled,
        shape = DialogButtonShape,
        contentPadding = PaddingValues(14.dp),
        border = BorderStroke(1.dp, MaterialTheme.minColors.border),
        colors = ButtonDefaults.outlinedButtonColors(
            contentColor = if (stop) MaterialTheme.colorScheme.error else MaterialTheme.minColors.text2,
        ),
    ) {
        ProvideTextStyle(MaterialTheme.typography.labelLarge) { content() }
    }
}

/**
 * Confirmation of a destructive action (TASK-190): [title] asks the question,
 * [body] adds what follows if given, the stop-coloured [confirmLabel] runs
 * [onConfirm] and Cancel runs [onDismiss].
 */
@Composable
fun ConfirmStopDialog(
    title: String,
    confirmLabel: String,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
    body: String? = null,
) {
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = body?.let { { Text(it) } },
        confirmButton = {
            DialogPrimaryButton(stop = true, onClick = onConfirm) { Text(confirmLabel) }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) {
                Text(stringResource(android.R.string.cancel))
            }
        },
    )
}
