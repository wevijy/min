// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.ui.semantics.heading
import androidx.annotation.StringRes
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import org.min.android.R
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors
import org.min.android.ui.theme.softFill

/*
 * TASK-674 (design page `target/design-review/settings-v2`, agreed by the
 * decided 2026-12-09): the parts every settings screen is built from. A row says
 * one short line under its title; the full explanation leaves the row for an
 * [InfoCard], opened by the (i) after the title (decision 1). Icons are
 * outline glyphs without tiles, in the secondary text tone (variant B, §9).
 */

/** Size of the outline glyph at the start of a settings row. */
val SettingsIconSize = 24.dp

/** Size of the (i) glyph after a row's title. */
private val InfoGlyphSize = 18.dp

/** Size of the round field behind the glyph on top of an [InfoCard]. */
private val InfoCardGlyphField = 44.dp

/** The widest an [InfoCard] grows on a tablet: near-square, not a banner. */
private val InfoCardMaxWidth = 400.dp

/** Thickness of the hairline between rows and of a group's outline. */
private val Hairline = 1.dp

/** Where the text of a row with a leading glyph starts: the glyph and its gaps. */
val SettingsTextInset: Dp = MinSpacing.s16 + SettingsIconSize + MinSpacing.s16

/**
 * The full explanation of a setting, shown on demand. [paragraphs] are the
 * text (the first one is the answer, the rest are muted); [note] stands
 * apart under a rule — usually the way to a neighbouring setting.
 */
@Immutable
data class InfoCard(
    val icon: ImageVector,
    @StringRes val title: Int,
    val paragraphs: List<Int>,
    @StringRes val note: Int? = null,
)

/** What stands at the end of a [SettingsRow]. */
sealed interface Trailing {
    /** Opens another screen. */
    data object Chevron : Trailing

    /** The row is the switch; the M3 switch only shows its state. */
    data class Switch(val on: Boolean) : Trailing

    /** The current value; with [opens], a chevron says a tap changes it. */
    data class Value(val text: String, val opens: Boolean = true) : Trailing

    /** Nothing at the end. */
    data object None : Trailing
}

/**
 * A titled group of settings on its own card. [count] stands at the end of
 * the label (a list's length); [intro] says what the list is, between the label
 * and the card; [footer] is one line under the card. Rows inside are
 * separated by hairlines inset to [dividerInset].
 */
@Composable
fun SettingsGroup(
    modifier: Modifier = Modifier,
    label: String? = null,
    count: Int? = null,
    intro: String? = null,
    footer: String? = null,
    dividerInset: Dp = SettingsTextInset,
    content: @Composable () -> Unit,
) {
    Column(modifier = modifier.fillMaxWidth()) {
        if (label != null) SettingsGroupLabel(label, count)
        if (intro != null) {
            Text(
                intro,
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(start = MinSpacing.s28, end = MinSpacing.s28, bottom = MinSpacing.s8),
            )
        }
        val rule = MaterialTheme.minColors.border
        val cuts = remember { mutableListOf<Int>() }
        Layout(
            content = content,
            modifier = Modifier
                .then(if (label == null) Modifier.padding(top = MinSpacing.s16) else Modifier)
                .padding(horizontal = MinSpacing.s12)
                .fillMaxWidth()
                .clip(MinShapes.card)
                .background(MaterialTheme.colorScheme.surface)
                .border(Hairline, rule, MinShapes.card)
                .drawBehind {
                    val inset = dividerInset.toPx()
                    for (y in cuts) {
                        drawLine(rule, Offset(inset, y.toFloat()), Offset(size.width, y.toFloat()), Hairline.toPx())
                    }
                },
        ) { measurables, constraints ->
            val loose = constraints.copy(minHeight = 0)
            val placeables = measurables.map { it.measure(loose) }
            val height = placeables.sumOf { it.height }
            layout(constraints.maxWidth, height) {
                cuts.clear()
                var y = 0
                placeables.forEachIndexed { i, p ->
                    if (i > 0 && p.height > 0) cuts += y
                    p.place(0, y)
                    y += p.height
                }
            }
        }
        if (footer != null) {
            Text(
                footer,
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(start = MinSpacing.s28, end = MinSpacing.s28, top = MinSpacing.s8),
            )
        }
    }
}

/** The caption over a [SettingsGroup]; [count] at its end when given. */
@Composable
fun SettingsGroupLabel(text: String, count: Int? = null) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = MinSpacing.s28, end = MinSpacing.s28, top = MinSpacing.s20, bottom = MinSpacing.s8)
            // TASK-719 (design audit №40): a heading for TalkBack, as [ListSectionLabel].
            .semantics(mergeDescendants = true) { heading() },
    ) {
        Text(
            text.uppercase(),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.labelMedium,
            modifier = Modifier.weight(1f),
        )
        if (count != null) {
            Text(count.toString(), color = MaterialTheme.minColors.text3, style = MaterialTheme.typography.labelMedium)
        }
    }
}

/**
 * One settings row: an outline glyph, the title with an optional (i) after
 * it, one line under it, and [trailing]. A [Trailing.Switch] row toggles as
 * a whole (one focus stop, role Switch); any other row with [onClick] is a
 * button. The (i) is a separate button: a tap on it opens [info] and does
 * not touch the setting. [dependent] indents the row under the one it
 * depends on, with a connector.
 */
@Composable
fun SettingsRow(
    title: String,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    icon: ImageVector? = null,
    trailing: Trailing = Trailing.None,
    info: InfoCard? = null,
    dependent: Boolean = false,
    enabled: Boolean = true,
    subtitleColor: Color = MaterialTheme.minColors.text2,
    /** Something shown before [trailing]: a sample of the value (the avatar of "Avatar color"). */
    end: (@Composable () -> Unit)? = null,
    onClick: (() -> Unit)? = null,
    onToggle: ((Boolean) -> Unit)? = null,
    /** TASK-720: a destructive row ("Delete all data") takes the error colour for both. */
    titleColor: Color = MaterialTheme.colorScheme.onSurface,
    iconTint: Color = MaterialTheme.minColors.text2,
) {
    var showInfo by rememberSaveable { mutableStateOf(false) }
    val connector = MaterialTheme.minColors.text3
    val action = when {
        trailing is Trailing.Switch && onToggle != null ->
            Modifier.switchRow(on = trailing.on, enabled = enabled, onChange = onToggle)
        onClick != null -> Modifier.clickable(enabled = enabled, role = Role.Button, onClick = onClick)
        else -> Modifier
    }
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = SettingsRowMinHeight)
            .then(action)
            .then(if (dependent) Modifier.drawBehind { drawConnector(connector) } else Modifier)
            .padding(
                start = if (dependent) SettingsTextInset else MinSpacing.s16,
                end = MinSpacing.s16,
                top = MinSpacing.s12,
                bottom = MinSpacing.s12,
            ),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s16),
    ) {
        if (icon != null) {
            Icon(icon, null, tint = iconTint, modifier = Modifier.size(SettingsIconSize))
        }
        Column(modifier = Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    title,
                    color = if (enabled) titleColor else MaterialTheme.minColors.text3,
                    style = MaterialTheme.typography.labelLarge,
                    modifier = Modifier.weight(1f, fill = false),
                )
                if (info != null) InfoButton(title) { showInfo = true }
            }
            if (subtitle != null) {
                Text(
                    subtitle,
                    color = subtitleColor,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(top = MinSpacing.s2),
                )
            }
        }
        end?.invoke()
        TrailingPart(trailing)
    }
    if (showInfo && info != null) InfoCardDialog(info) { showInfo = false }
}

/** Floor of a row's height: the design's 56 dp list row, never less than a touch target. */
private val SettingsRowMinHeight = 56.dp

/** The L-shaped line from the row above into a dependent row. */
private fun androidx.compose.ui.graphics.drawscope.DrawScope.drawConnector(color: Color) {
    val x = (MinSpacing.s16 + SettingsIconSize / 2).toPx()
    val end = x + MinSpacing.s12.toPx()
    val mid = size.height / 2
    val stroke = 1.5.dp.toPx()
    val tone = color.copy(alpha = CONNECTOR_ALPHA)
    drawLine(tone, Offset(x, 0f), Offset(x, mid), stroke)
    drawLine(tone, Offset(x, mid), Offset(end, mid), stroke)
}

private const val CONNECTOR_ALPHA = 0.45f

@Composable
private fun TrailingPart(trailing: Trailing) {
    when (trailing) {
        Trailing.Chevron -> Icon(MinIcons.Chevron, null, tint = MaterialTheme.minColors.text3, modifier = Modifier.size(18.dp))
        is Trailing.Switch -> Switch(checked = trailing.on, onCheckedChange = null)
        is Trailing.Value -> Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                trailing.text,
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodyMedium,
                textAlign = TextAlign.End,
                modifier = Modifier.widthIn(max = ValueMaxWidth),
            )
            if (trailing.opens) {
                Icon(MinIcons.Chevron, null, tint = MaterialTheme.minColors.text3, modifier = Modifier.size(18.dp))
            }
        }
        Trailing.None -> Unit
    }
}

/** A value at a row's end never takes more than this; the title keeps the rest. */
private val ValueMaxWidth = 140.dp

/**
 * The (i) after a row's title. A button of its own, labelled with what it
 * explains; its glyph is small, and the touch area reaches 48 dp through
 * Compose's minimum touch target for small pointer targets.
 */
@Composable
fun InfoButton(about: String, onClick: () -> Unit) {
    val label = stringResource(R.string.settings_info_cd, about)
    Box(
        modifier = Modifier
            .padding(start = MinSpacing.s4)
            .size(SettingsIconSize)
            .clip(CircleShape)
            .clickable(role = Role.Button, onClick = onClick)
            .semantics { contentDescription = label },
        contentAlignment = Alignment.Center,
    ) {
        Icon(MinIcons.Info, null, tint = MaterialTheme.minColors.text3, modifier = Modifier.size(InfoGlyphSize))
    }
}

/**
 * The full explanation of a setting: a card in the middle of the screen
 * over a dim, near-square with [MinShapes.dialog] corners, one "Got it".
 */
@Composable
fun InfoCardDialog(card: InfoCard, onDismiss: () -> Unit) {
    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(
            shape = MinShapes.dialog,
            color = MaterialTheme.colorScheme.surface,
            border = androidx.compose.foundation.BorderStroke(Hairline, MaterialTheme.minColors.border),
            modifier = Modifier
                .padding(horizontal = MinSpacing.s20)
                .widthIn(max = InfoCardMaxWidth)
                .fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(start = MinSpacing.s24, end = MinSpacing.s24, top = MinSpacing.s24, bottom = MinSpacing.s8),
            ) {
                Box(
                    modifier = Modifier
                        .size(InfoCardGlyphField)
                        .clip(CircleShape)
                        .background(MaterialTheme.minColors.surface2),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(card.icon, null, tint = MaterialTheme.minColors.text2)
                }
                Text(
                    stringResource(card.title),
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.titleLarge,
                    modifier = Modifier.padding(top = MinSpacing.s12),
                )
                card.paragraphs.forEachIndexed { i, p ->
                    Text(
                        stringResource(p),
                        color = if (i == 0) MaterialTheme.colorScheme.onSurface else MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.padding(top = MinSpacing.s12),
                    )
                }
                card.note?.let { note ->
                    HorizontalDivider(
                        color = MaterialTheme.minColors.border,
                        modifier = Modifier.padding(top = MinSpacing.s12),
                    )
                    Text(
                        stringResource(note),
                        color = MaterialTheme.minColors.text3,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(top = MinSpacing.s12),
                    )
                }
                Row(modifier = Modifier.fillMaxWidth().padding(top = MinSpacing.s8), horizontalArrangement = Arrangement.End) {
                    TextButton(onClick = onDismiss) { Text(stringResource(R.string.settings_info_ok)) }
                }
            }
        }
    }
}

/**
 * A row's look without its action, stacked: glyph, title (and [subtitle]),
 * and a control under them across the row ([content]) — a slider, a strip
 * of choices, swatches.
 */
@Composable
fun SettingsStackRow(
    title: String,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    subtitle: String? = null,
    titleEnd: (@Composable () -> Unit)? = null,
    // TASK-719 (design audit №45): off is said as on [SettingsRow] — a grey title.
    enabled: Boolean = true,
    content: @Composable ColumnScope.() -> Unit,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s16),
    ) {
        if (icon != null) {
            Icon(icon, null, tint = MaterialTheme.minColors.text2, modifier = Modifier.size(SettingsIconSize))
        }
        Column(modifier = Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    title,
                    color = if (enabled) MaterialTheme.colorScheme.onSurface else MaterialTheme.minColors.text3,
                    style = MaterialTheme.typography.labelLarge,
                    modifier = Modifier.weight(1f, fill = false),
                )
                titleEnd?.invoke()
            }
            if (subtitle != null) {
                Text(
                    subtitle,
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(top = MinSpacing.s2),
                )
            }
            content()
        }
    }
}

/**
 * Something that asks for attention on the settings hub — notifications
 * off, a recovery phrase never checked: a card with one button, in calm
 * colours (the accent is not a warning, min-ui).
 */
@Composable
fun AttentionCard(icon: ImageVector, title: String, body: String, action: String, onAction: () -> Unit) {
    Row(
        modifier = Modifier
            .padding(start = MinSpacing.s12, end = MinSpacing.s12, top = MinSpacing.s12)
            .fillMaxWidth()
            .clip(MinShapes.card)
            .background(MaterialTheme.colorScheme.surface)
            .border(Hairline, MaterialTheme.minColors.border, MinShapes.card)
            .padding(MinSpacing.s16),
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s16),
    ) {
        Icon(icon, null, tint = MaterialTheme.minColors.text2, modifier = Modifier.size(SettingsIconSize))
        Column(modifier = Modifier.weight(1f)) {
            Text(title, color = MaterialTheme.colorScheme.onSurface, style = MaterialTheme.typography.titleMedium)
            Text(
                body,
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(top = MinSpacing.s2),
            )
            TonalButton(action, onAction, modifier = Modifier.padding(top = MinSpacing.s8))
        }
    }
}

/** A tonal button: the primary tone on its soft fill. [wide] fills the width. */
@Composable
fun TonalButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    wide: Boolean = false,
    icon: ImageVector? = null,
    enabled: Boolean = true,
) {
    FilledTonalButton(
        onClick = onClick,
        enabled = enabled,
        shape = MinShapes.button,
        colors = ButtonDefaults.filledTonalButtonColors(
            containerColor = softFill(MaterialTheme.colorScheme.primary),
            contentColor = MaterialTheme.colorScheme.primary,
        ),
        modifier = if (wide) modifier.fillMaxWidth().heightIn(min = MinDimens.touchTarget) else modifier,
    ) {
        if (icon != null) {
            // TASK-719 (design audit №41): the gap after the icon, not padding inside its 18 dp.
            Icon(icon, null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(MinSpacing.s8))
        }
        Text(text, style = MaterialTheme.typography.titleSmall)
    }
}

/** One choice of a [ChoiceSheet]: its label and an optional line under it. */
@Immutable
data class Choice(val label: String, val detail: String? = null)

/**
 * The choices of a setting in a bottom sheet, one line of explanation under
 * each (TASK-674, 5.3: a strip of four or five segments read worse). A tap
 * chooses and closes.
 */
@Composable
fun ChoiceSheet(
    title: String,
    choices: List<Choice>,
    selected: Int,
    onSelect: (Int) -> Unit,
    onDismiss: () -> Unit,
    subtitle: String? = null,
) {
    MinSheet(onDismiss = onDismiss) {
        ChoiceList(title, choices, selected, onSelect = { onSelect(it); onDismiss() }, subtitle = subtitle)
    }
}

/** The body of a [ChoiceSheet]; on its own so a test and a preview see it without a window. */
@Composable
fun ChoiceList(title: String, choices: List<Choice>, selected: Int, onSelect: (Int) -> Unit, subtitle: String? = null) {
    Column {
        Text(
            title,
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.titleLarge,
            modifier = Modifier.padding(horizontal = MinSpacing.s16),
        )
        if (subtitle != null) {
            Text(
                subtitle,
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(start = MinSpacing.s16, end = MinSpacing.s16, top = MinSpacing.s4),
            )
        }
        Column(modifier = Modifier.padding(top = MinSpacing.s8).selectableGroup()) {
            choices.forEachIndexed { i, choice -> ChoiceOption(choice, i == selected) { onSelect(i) } }
        }
    }
}

/** One radio of a [ChoiceList]; the whole row is the radio button. */
@Composable
fun ChoiceOption(choice: Choice, selected: Boolean, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = MinDimens.touchTarget)
            .clip(MinShapes.menuItem)
            .selectable(selected = selected, role = Role.RadioButton, onClick = onClick)
            .padding(horizontal = MinSpacing.s4, vertical = MinSpacing.s8),
        verticalAlignment = if (choice.detail == null) Alignment.CenterVertically else Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
    ) {
        RadioButton(selected = selected, onClick = null, modifier = Modifier.size(MinDimens.touchTarget))
        Column(modifier = Modifier.weight(1f).then(if (choice.detail == null) Modifier else Modifier.padding(top = MinSpacing.s12))) {
            Text(choice.label, color = MaterialTheme.colorScheme.onSurface, style = MaterialTheme.typography.labelLarge)
            if (choice.detail != null) {
                Text(
                    choice.detail,
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(top = MinSpacing.s2),
                )
            }
        }
    }
}

/** A row whose value is picked in a [ChoiceSheet]: the value at its end, the sheet on a tap. */
@Composable
fun ChoiceValueRow(
    title: String,
    choices: List<Choice>,
    selected: Int,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    subtitle: String? = null,
    sheetSubtitle: String? = null,
    dependent: Boolean = false,
    enabled: Boolean = true,
) {
    var open by rememberSaveable { mutableStateOf(false) }
    SettingsRow(
        title = title,
        modifier = modifier,
        subtitle = subtitle,
        icon = icon,
        trailing = Trailing.Value(choices.getOrNull(selected)?.label.orEmpty()),
        dependent = dependent,
        enabled = enabled,
        onClick = { open = true },
    )
    if (open) {
        ChoiceSheet(
            title = title,
            subtitle = sheetSubtitle,
            choices = choices,
            selected = selected,
            onSelect = onSelect,
            onDismiss = { open = false },
        )
    }
}

@MinPreviews
@Composable
private fun SettingsKitPreview() {
    MinPreviewSurface {
        Column(modifier = Modifier.padding(bottom = MinSpacing.s16)) {
            AttentionCard(MinIcons.BellOff, "Notifications are off", "New messages arrive without a sound", "Turn on") {}
            SettingsGroup(label = "This phone") {
                SettingsRow("App lock", subtitle = "Off", icon = MinIcons.Lock, trailing = Trailing.Chevron, onClick = {})
                SettingsRow(
                    "Hide the screen from screenshots",
                    subtitle = "And the preview in Recents",
                    icon = MinIcons.Phone,
                    trailing = Trailing.Switch(true),
                    info = InfoCard(MinIcons.Phone, R.string.settings_info_ok, emptyList()),
                    onToggle = {},
                )
                SettingsRow("Show read", subtitle = "Ticks in your chats", trailing = Trailing.Switch(false), dependent = true, onToggle = {})
                SettingsRow("Blocked", icon = MinIcons.Block, trailing = Trailing.Value("None"), onClick = {})
            }
            SettingsGroup(label = "Choices", footer = "One line under the group.") {
                ChoiceList(
                    title = "Through a mail node",
                    choices = listOf(Choice("Always", "Over Bluetooth too"), Choice("Not over Bluetooth")),
                    selected = 1,
                    onSelect = {},
                )
            }
        }
    }
}

/** The info card itself, as it opens over a screen. */
@MinPreviews
@Composable
private fun InfoCardPreview() {
    MinPreviewSurface {
        Box(modifier = Modifier.padding(vertical = MinSpacing.s24)) {
            InfoCardBody()
        }
    }
}

@Composable
private fun InfoCardBody() {
    // The dialog's window does not render in a JVM preview; the same content on the page does.
    Surface(
        shape = MinShapes.dialog,
        color = MaterialTheme.colorScheme.surface,
        modifier = Modifier.padding(horizontal = MinSpacing.s20).fillMaxWidth(),
    ) {
        Column(modifier = Modifier.padding(MinSpacing.s24)) {
            Box(
                modifier = Modifier.size(InfoCardGlyphField).clip(CircleShape).background(MaterialTheme.minColors.surface2),
                contentAlignment = Alignment.Center,
            ) { Icon(MinIcons.Screenshot, null, tint = MaterialTheme.minColors.text2) }
            Text(
                stringResource(R.string.s_ask_noss),
                style = MaterialTheme.typography.titleLarge,
                modifier = Modifier.padding(top = MinSpacing.s12),
            )
            Text(
                stringResource(R.string.s_ask_noss_info_1),
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(top = MinSpacing.s12),
            )
            Text(
                stringResource(R.string.s_ask_noss_info_2),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(top = MinSpacing.s12),
            )
        }
    }
}
