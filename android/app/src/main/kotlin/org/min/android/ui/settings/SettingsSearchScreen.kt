// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import java.util.Locale
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinSearchField
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.components.SettingsIconSize
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors

/**
 * TASK-726 (decided 2026-12-17, mockup `target/design/1217` §726): search in
 * Settings, as Telegram has it. The field takes the keyboard on the first
 * open; results follow each letter, the match lit; a row found by a synonym
 * says by which word. An empty query shows a hint and the sections, and so
 * does a query that finds nothing — the screen is never a dead end. Nothing
 * is kept between searches. A tap opens the row's page ([onOpen]) and lights
 * the row; «Back» from there comes back here with the query in place.
 *
 * The query lives in [SettingsSearchState], a view model of this screen's
 * entry of the back stack: it outlives the trip to a setting's page, yet
 * stays in memory — typed text does not go into the saved `Bundle`
 * (`PlaintextUiStatePolicyTest`).
 */
@Composable
fun SettingsSearchScreen(onBack: () -> Unit, onOpen: (Setting) -> Unit, state: SettingsSearchState = viewModel()) {
    val res = LocalResources.current
    val config = LocalConfiguration.current
    val entries = remember(res, config) { searchEntries(res) }
    val locale: Locale = config.locales.get(0) ?: Locale.ROOT
    val query = state.query
    val result = remember(query, entries) { searchSettings(query, entries, locale) }
    val sections = remember(entries) { entries.filter { it.setting.isSection } }
    Column(modifier = Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
        SearchHeader(query, onQuery = { state.query = it }, state = state, onBack = onBack)
        Column(modifier = Modifier.weight(1f).verticalScroll(rememberScrollState())) {
            when {
                query.isBlank() -> {
                    Note(stringResource(R.string.settings_search_hint))
                    SectionsGroup(sections, onOpen)
                }
                result.hits.isEmpty() -> {
                    NothingFound(query.trim())
                    SectionsGroup(sections, onOpen)
                }
                else -> {
                    result.retriedAs?.let { Note(stringResource(R.string.settings_search_retried, it)) }
                    SettingsGroup {
                        result.hits.forEach { HitRow(it, onOpen) }
                    }
                }
            }
            Spacer(Modifier.height(MinSpacing.s24))
        }
    }
}

/** The query of one search, and whether its field has taken the keyboard yet; in memory only. */
class SettingsSearchState : ViewModel() {
    var query by mutableStateOf("")
    var focusedOnce = false
}

/** "←", the field, "×" while there is a query; the keyboard comes up on the first open only. */
@Composable
private fun SearchHeader(query: String, onQuery: (String) -> Unit, state: SettingsSearchState, onBack: () -> Unit) {
    val focus = remember { FocusRequester() }
    LaunchedEffect(Unit) {
        if (!state.focusedOnce) {
            state.focusedOnce = true
            focus.requestFocus()
        }
    }
    Row(
        modifier = Modifier.fillMaxWidth().padding(start = MinSpacing.s4, end = MinSpacing.s4, top = MinSpacing.s8, bottom = MinSpacing.s8),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        IconButton(onClick = onBack) {
            Icon(MinIcons.Back, contentDescription = stringResource(R.string.nav_back), tint = MaterialTheme.colorScheme.onBackground)
        }
        MinSearchField(
            query = query,
            onQuery = onQuery,
            placeholder = stringResource(R.string.settings_search_placeholder),
            modifier = Modifier.weight(1f).testTag(SEARCH_FIELD_TAG),
            fieldModifier = Modifier.focusRequester(focus),
        )
        if (query.isNotEmpty()) {
            IconButton(onClick = { onQuery("") }) {
                Icon(MinIcons.X, contentDescription = stringResource(R.string.search_clear), tint = MaterialTheme.colorScheme.onBackground)
            }
        } else {
            Spacer(Modifier.width(MinSpacing.s12))
        }
    }
}

/** One quiet line above the list. */
@Composable
private fun Note(text: String) {
    Text(
        text,
        color = MaterialTheme.minColors.text2,
        style = MaterialTheme.typography.bodyMedium,
        modifier = Modifier.padding(start = MinSpacing.s28, end = MinSpacing.s28, top = MinSpacing.s12, bottom = MinSpacing.s4),
    )
}

@Composable
private fun NothingFound(query: String) {
    Column(
        modifier = Modifier.fillMaxWidth().padding(horizontal = MinSpacing.s28, vertical = MinSpacing.s24),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(
            stringResource(R.string.settings_search_nothing),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.titleMedium,
            textAlign = TextAlign.Center,
        )
        Text(
            stringResource(R.string.settings_search_nothing_body, query),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(top = MinSpacing.s4),
        )
    }
}

@Composable
private fun SectionsGroup(sections: List<SearchEntry>, onOpen: (Setting) -> Unit) {
    SettingsGroup(label = stringResource(R.string.settings_search_sections)) {
        sections.forEach { entry ->
            ResultRow(
                title = AnnotatedString(entry.title),
                subtitle = null,
                icon = iconOf(entry.setting.opens()),
                modifier = Modifier.testTag(hitTag(entry.setting)),
                onClick = { onOpen(entry.setting) },
            )
        }
    }
}

@Composable
private fun HitRow(hit: SettingsHit, onOpen: (Setting) -> Unit) {
    val accent = MaterialTheme.minColors.accent
    val title = remember(hit, accent) { litTitle(hit, SpanStyle(color = accent, fontWeight = FontWeight.SemiBold)) }
    val subtitle = hit.synonym?.let { stringResource(R.string.settings_search_by_word, hit.entry.crumb, it) } ?: hit.entry.crumb
    ResultRow(
        title = title,
        subtitle = subtitle,
        icon = iconOf(hit.entry.setting.opens()),
        modifier = Modifier.testTag(hitTag(hit.entry.setting)),
        onClick = { onOpen(hit.entry.setting) },
    )
}

/** The title with the part the query matched in [lit]. */
internal fun litTitle(hit: SettingsHit, lit: SpanStyle): AnnotatedString = buildAnnotatedString {
    val title = hit.entry.title
    val start = hit.matchStart
    val end = (start + hit.matchLength).coerceAtMost(title.length)
    if (start < 0 || end <= start) {
        append(title)
        return@buildAnnotatedString
    }
    append(title.substring(0, start))
    withStyle(lit) { append(title.substring(start, end)) }
    append(title.substring(end))
}

/** A settings row with an annotated title: glyph, title, one line, a button as a whole. */
@Composable
private fun ResultRow(title: AnnotatedString, subtitle: String?, icon: ImageVector, modifier: Modifier, onClick: () -> Unit) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = RowMinHeight)
            .clickable(role = Role.Button, onClick = onClick)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s16),
    ) {
        Icon(icon, null, tint = MaterialTheme.minColors.text2, modifier = Modifier.size(SettingsIconSize))
        Column(modifier = Modifier.weight(1f)) {
            Text(title, color = MaterialTheme.colorScheme.onSurface, style = MaterialTheme.typography.labelLarge)
            if (subtitle != null) {
                Text(
                    subtitle,
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(top = MinSpacing.s2),
                )
            }
        }
    }
}

/** The glyph of the section a page belongs to, as on the Settings tab. */
private fun iconOf(page: SettingsPage): ImageVector = when (page) {
    SettingsPage.HUB, SettingsPage.ACCOUNT, SettingsPage.BACKUP, SettingsPage.PHRASE, SettingsPage.PASSWORD -> MinIcons.Person
    SettingsPage.PRIVACY -> MinIcons.Shield
    SettingsPage.NOTIFICATIONS -> MinIcons.Bell
    SettingsPage.NETWORK -> MinIcons.Mesh
    SettingsPage.DATA -> MinIcons.Folder
    SettingsPage.APPEARANCE -> MinIcons.Palette
    SettingsPage.ABOUT -> MinIcons.MinMark
}

/** The design's 56 dp list row, as [org.min.android.ui.components.SettingsRow]. */
private val RowMinHeight = 56.dp

internal const val SEARCH_FIELD_TAG = "settings_search_field"

internal fun hitTag(setting: Setting) = "settings_search_hit:${setting.name}"
