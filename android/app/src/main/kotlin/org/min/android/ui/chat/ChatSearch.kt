// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.ui.semantics.Role
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.service.MsgSearchResult
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.NoSearchResults
import org.min.android.ui.components.SearchMoreLine
import org.min.android.ui.components.SearchState
import org.min.android.ui.components.rememberClockFormat
import org.min.android.ui.components.searchKeys
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors

/**
 * Unit 13: search row under the chat header. Its own field, not a reuse
 * of the composer: they have different text fates (the query is sent nowhere) and
 * different state. The cross clears the query but does not close the mode — closing
 * lives on the same icon in the header as opening does.
 *
 * TASK-668: the field is a capsule, as the composer's pill is, with the
 * magnifier at its start; it takes the focus when the search opens.
 */
@Composable
internal fun ChatSearchBar(
    query: String,
    onQueryChange: (String) -> Unit,
    onClear: () -> Unit,
) {
    val clearDesc = stringResource(R.string.search_clear)
    val focus = remember { FocusRequester() }
    LaunchedEffect(Unit) { runCatching { focus.requestFocus() } }
    Row(
        modifier = Modifier
            .chatTag(ChatElement.SEARCH_BAR)
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .padding(start = MinSpacing.s12, end = MinSpacing.s12, bottom = MinSpacing.s8)
            .clip(MinShapes.inputBar)
            .background(MaterialTheme.minColors.surface2)
            .padding(start = MinSpacing.s16),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(MinIcons.Search, contentDescription = null, tint = MaterialTheme.minColors.text2, modifier = Modifier.size(18.dp))
        TextField(
            value = query,
            onValueChange = onQueryChange,
            modifier = Modifier.weight(1f).focusRequester(focus),
            singleLine = true,
            placeholder = { Text(stringResource(R.string.chat_search_hint)) },
            shape = MinShapes.inputField,
            colors = TextFieldDefaults.colors(
                focusedContainerColor = Color.Transparent,
                unfocusedContainerColor = Color.Transparent,
                focusedIndicatorColor = Color.Transparent,
                unfocusedIndicatorColor = Color.Transparent,
                focusedPlaceholderColor = MaterialTheme.minColors.text2,
                unfocusedPlaceholderColor = MaterialTheme.minColors.text2,
            ),
        )
        if (query.isNotEmpty()) {
            IconButton(onClick = onClear) {
                Icon(MinIcons.X, contentDescription = clearDesc, tint = MaterialTheme.minColors.text2, modifier = Modifier.size(20.dp))
            }
        }
    }
}

/**
 * Unit 13: search matches within one chat. Results come from Store already
 * narrowed by chat (`searchInChat`) — filtering them here is not allowed: the limit
 * cuts results BEFORE the filter, and a match is lost once a neighbouring chat
 * fills the limit with fresh ones (measurement `arm_before_narrowing_outside_loses_the_chat`).
 * A separate composable — for ChatScreen register pressure (ART limit 256).
 *
 * TASK-668: a tap on a row hands its hit to [onHit] (the chat jumps to the
 * message), and the words of [query] stand out in the row.
 */
@Composable
internal fun ChatSearchResults(
    search: SearchState<MsgSearchResult>,
    todayStr: String,
    yesterdayStr: String,
    modifier: Modifier = Modifier,
    query: String = "",
    onHit: (MsgSearchResult) -> Unit = {},
) {
    val hits = search.hits
    if (hits.isEmpty()) {
        NoSearchResults(search, modifier)
        return
    }
    val ctx = LocalContext.current
    val clock = rememberClockFormat()
    val youPrefix = stringResource(R.string.search_you_prefix)
    val openLabel = stringResource(R.string.chat_search_open_hit)
    val accent = MaterialTheme.colorScheme.primary
    // The keyboard goes away with the results: the feed needs the room.
    val focus = LocalFocusManager.current
    val keys = remember(hits) { searchKeys(hits) { "${it.timeMs}:${it.mine}" } }
    LazyColumn(modifier = modifier) {
        itemsIndexed(hits, key = { i, _ -> keys[i] }) { _, hit ->
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(onClickLabel = openLabel, role = Role.Button) {
                        focus.clearFocus()
                        onHit(hit)
                    }
                    .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
            ) {
                Text(
                    dateLabel(ctx, hit.timeMs, todayStr, yesterdayStr) + " · " +
                        clock.format(java.util.Date(hit.timeMs)),
                    color = MaterialTheme.minColors.text3,
                    style = MaterialTheme.typography.labelSmall,
                )
                Text(
                    marked(if (hit.mine) "$youPrefix ${hit.text}" else hit.text, query, accent),
                    color = MaterialTheme.colorScheme.onBackground,
                    style = MaterialTheme.typography.bodyMedium,
                    maxLines = 3,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            HorizontalDivider(color = MaterialTheme.minColors.border)
        }
        item(key = "search-more") { SearchMoreLine(search) }
    }
}

/** [text] with every case-blind occurrence of [query] in [accent], semibold. */
internal fun marked(text: String, query: String, accent: Color): AnnotatedString = buildAnnotatedString {
    append(text)
    val q = query.trim()
    if (q.isEmpty()) return@buildAnnotatedString
    var from = 0
    while (from <= text.length - q.length) {
        val at = text.indexOf(q, from, ignoreCase = true)
        if (at < 0) break
        addStyle(SpanStyle(color = accent, fontWeight = FontWeight.SemiBold), at, at + q.length)
        from = at + q.length
    }
}

@MinPreviews
@Composable
private fun ChatSearchPreview() {
    MinPreviewSurface {
        Column {
            ChatSearchBar(query = "метро", onQueryChange = {}, onClear = {})
            ChatSearchResults(
                search = SearchState(
                    hits = listOf(
                        MsgSearchResult("aa", "Boris", mine = false, text = "Встречаемся у метро в шесть", timeMs = PREVIEW_MS),
                        MsgSearchResult("aa", "Boris", mine = true, text = "До метро десять минут пешком", timeMs = PREVIEW_MS - 3_600_000),
                    ),
                    pending = false,
                ),
                todayStr = "Сегодня",
                yesterdayStr = "Вчера",
                query = "метро",
            )
        }
    }
}

@MinPreviews
@Composable
private fun ChatSearchEmptyBarPreview() {
    MinPreviewSurface { ChatSearchBar(query = "", onQueryChange = {}, onClear = {}) }
}

private const val PREVIEW_MS = 1_765_000_000_000L
