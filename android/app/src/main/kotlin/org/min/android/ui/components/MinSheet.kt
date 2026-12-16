// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.ui.semantics.Role
import androidx.activity.compose.BackHandler
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.BottomSheetDefaults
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
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.SecureFlagPolicy
import org.min.android.R
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * Bottom sheet in the prototype's system (`.sheet`, `site/prototype/app.css`):
 * surface, 20 dp top corners, a 36×4 handle, content padded 12 dp at the
 * sides. Opens fully expanded — the sheets here are short. With
 * [dismissible] false the sheet only closes when the caller removes it;
 * a swipe, scrim tap or Back it refused is reported to [onBlockedDismiss].
 * [secure] marks a sheet that shows a secret (recovery phrase, backup
 * password): its window gets FLAG_SECURE whatever the activity has.
 * [edgeToEdge] drops the side padding for a sheet whose rows run the full
 * width and pad themselves (a list of people, a card of settings rows).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MinSheet(
    onDismiss: () -> Unit,
    dismissible: Boolean = true,
    secure: Boolean = false,
    onBlockedDismiss: (() -> Unit)? = null,
    // TASK-658: the message sheet leaves the dim to the chat, which keeps the
    // lifted message bright (`MessageSpotlight`).
    scrimColor: Color = BottomSheetDefaults.ScrimColor,
    edgeToEdge: Boolean = false,
    content: @Composable ColumnScope.() -> Unit,
) {
    // Read through state: the sheet state keeps the first lambda it is given,
    // and a guard that turns on while typing must reach it.
    val canHide by rememberUpdatedState(dismissible)
    val blocked by rememberUpdatedState(onBlockedDismiss)
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        scrimColor = scrimColor,
        // The sheet is its own window: FLAG_SECURE of the activity does not
        // cover it, so a secret shown here sets the flag itself (TASK-194).
        properties = ModalBottomSheetProperties(
            securePolicy = if (secure) SecureFlagPolicy.SecureOn else SecureFlagPolicy.Inherit,
        ),
        // A sheet that must be answered (`dismissible = false`) refuses to
        // hide: swipe, scrim tap and back all ask this first.
        sheetState = rememberModalBottomSheetState(
            skipPartiallyExpanded = true,
            confirmValueChange = remember {
                { value: SheetValue ->
                    val refused = value == SheetValue.Hidden && !canHide
                    if (refused) blocked?.invoke()
                    !refused
                }
            },
        ),
        shape = MinShapes.sheet,
        containerColor = MaterialTheme.colorScheme.surface,
        dragHandle = { SheetHandle() },
        // TASK-806: the sheet stops under the status bar, and its content takes
        // only the bottom inset (Material's default is bottom and top). With
        // the default the content is padded by the part of the status bar the
        // sheet covers, which Material works out from the sheet's offset: a
        // sheet tall enough to reach the bar changed its height with every
        // pixel it moved, its anchor moved with it, and a small drag slid the
        // sheet behind its own content, then swung it back on settling
        // (measured on the emulator: the edge went 133 px, the content under
        // it 6). A fixed top keeps the anchors still.
        modifier = Modifier.windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Top)),
        contentWindowInsets = { WindowInsets.safeDrawing.only(WindowInsetsSides.Bottom) },
    ) {
        // Back in the sheet's window calls `hide()` directly, past
        // `confirmValueChange`: a sheet that refuses to hide catches it here.
        BackHandler(enabled = !dismissible) { onBlockedDismiss?.invoke() }
        val side = if (edgeToEdge) 0.dp else MinSpacing.s12
        Column(
            modifier = Modifier.padding(start = side, end = side, bottom = MinSpacing.s24),
            content = content,
        )
    }
}

@Composable
private fun SheetHandle() {
    Box(
        modifier = Modifier
            .padding(top = MinSpacing.s12, bottom = MinSpacing.s16)
            .size(width = 36.dp, height = 4.dp)
            .clip(MinShapes.bar)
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
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = MinDimens.touchTarget)
            .clip(MinShapes.menuItem)
            .clickable(role = Role.Button, onClick = onClick)
            .padding(MinSpacing.s12),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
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
 * [DialogGhostButton] in [dismissButton]. Set [discardGuard] while the
 * dialog holds input the user typed: dismissing it then asks first.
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
    discardGuard: Boolean = false,
) {
    // TASK-558: with something typed ([discardGuard]), a stray tap or Back
    // asks first instead of throwing the input away.
    var asking by remember { mutableStateOf(false) }
    MinSheet(
        onDismiss = onDismissRequest,
        dismissible = dismissible && !discardGuard,
        secure = secure,
        onBlockedDismiss = if (dismissible) ({ asking = true }) else null,
    ) {
        if (title != null) {
            Box(modifier = Modifier.padding(start = MinSpacing.s8, end = MinSpacing.s8, bottom = MinSpacing.s12)) {
                ProvideTextStyle(
                    MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold),
                    title,
                )
            }
        }
        if (text != null) {
            Box(modifier = Modifier.padding(start = MinSpacing.s8, end = MinSpacing.s8, bottom = MinSpacing.s16)) {
                CompositionLocalProvider(LocalContentColor provides MaterialTheme.minColors.text2) {
                    ProvideTextStyle(MaterialTheme.typography.bodyMedium, text)
                }
            }
        }
        Column(
            modifier = Modifier.fillMaxWidth().padding(horizontal = MinSpacing.s8),
            verticalArrangement = Arrangement.spacedBy(MinSpacing.s8),
        ) {
            confirmButton()
            dismissButton?.invoke()
        }
    }
    if (asking) {
        ConfirmStopDialog(
            title = stringResource(R.string.form_discard_title),
            confirmLabel = stringResource(R.string.form_discard),
            cancelLabel = stringResource(R.string.form_keep_editing),
            onConfirm = {
                asking = false
                onDismissRequest()
            },
            onDismiss = { asking = false },
        )
    }
}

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
        modifier = modifier.fillMaxWidth().heightIn(min = MinDimens.touchTarget),
        enabled = enabled,
        shape = MinShapes.button,
        contentPadding = PaddingValues(MinSpacing.s16),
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
        modifier = modifier.fillMaxWidth().heightIn(min = MinDimens.touchTarget),
        enabled = enabled,
        shape = MinShapes.button,
        contentPadding = PaddingValues(MinSpacing.s16),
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
 * [onConfirm] and [cancelLabel] (Cancel unless given) runs [onDismiss].
 */
@Composable
fun ConfirmStopDialog(
    title: String,
    confirmLabel: String,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
    body: String? = null,
    cancelLabel: String? = null,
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
                Text(cancelLabel ?: stringResource(R.string.cancel))
            }
        },
    )
}
