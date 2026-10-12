// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.min.android.ui.components.searchKeys
import org.min.android.ui.components.rememberClockFormat
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import org.min.android.R
import org.min.android.service.MsgSearchResult
import org.min.android.ui.components.NoSearchResults
import org.min.android.ui.components.SearchMoreLine
import org.min.android.ui.components.SearchState
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * Unit 13: search row under the chat header. Its own field, not a reuse
 * of the composer: they have different text fates (the query is sent nowhere) and
 * different state. The cross clears the query but does not close the mode — closing
 * lives on the same icon in the header as opening does.
 */
@Composable
internal fun ChatSearchBar(
    query: String,
    onQueryChange: (String) -> Unit,
    onClear: () -> Unit,
) {
    val clearDesc = stringResource(R.string.search_clear)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .padding(start = 12.dp, end = 6.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        TextField(
            value = query,
            onValueChange = onQueryChange,
            modifier = Modifier.weight(1f),
            singleLine = true,
            placeholder = { Text(stringResource(R.string.chat_search_hint)) },
            shape = MinShapes.inputField,
            colors = TextFieldDefaults.colors(
                focusedContainerColor = Color.Transparent,
                unfocusedContainerColor = Color.Transparent,
                focusedIndicatorColor = Color.Transparent,
                unfocusedIndicatorColor = Color.Transparent,
            ),
        )
        if (query.isNotEmpty()) {
            IconButton(onClick = onClear) {
                Text(
                    "✕",
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.semantics { contentDescription = clearDesc },
                )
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
 */
@Composable
internal fun ChatSearchResults(
    search: SearchState<MsgSearchResult>,
    todayStr: String,
    yesterdayStr: String,
    modifier: Modifier = Modifier,
) {
    val hits = search.hits
    if (hits.isEmpty()) {
        NoSearchResults(search, modifier)
        return
    }
    val ctx = LocalContext.current
    val clock = rememberClockFormat()
    val youPrefix = stringResource(R.string.search_you_prefix)
    val keys = remember(hits) { searchKeys(hits) { "${it.timeMs}:${it.mine}" } }
    LazyColumn(modifier = modifier) {
        itemsIndexed(hits, key = { i, _ -> keys[i] }) { _, hit ->
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 10.dp),
            ) {
                Text(
                    dateLabel(ctx, hit.timeMs, todayStr, yesterdayStr) + " · " +
                        clock.format(java.util.Date(hit.timeMs)),
                    color = MaterialTheme.minColors.text3,
                    style = MaterialTheme.typography.labelSmall,
                )
                Text(
                    if (hit.mine) "$youPrefix ${hit.text}" else hit.text,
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
