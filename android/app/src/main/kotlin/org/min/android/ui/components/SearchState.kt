// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.layout.Box
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.min.android.R
import org.min.android.ui.theme.minColors

/**
 * Search results gathered so far for one query, page by page. The store
 * searches a page of the newest messages per call; [next] is where the
 * following page resumes, `null` once everything kept has been searched.
 * [scanned] is how many messages the pages so far have searched.
 */
data class PagedHits<T, C>(
    val hits: List<T> = emptyList(),
    val scanned: Int = 0,
    val next: C? = null,
    // TASK-518 (5): the search itself failed; "nothing found" would be false.
    val failed: Boolean = false,
) {
    /** Older messages are left unsearched: the screen says so and offers to go on. */
    val truncated: Boolean get() = next != null

    /** These results followed by the next [page]'s. */
    fun append(page: PagedHits<T, C>): PagedHits<T, C> =
        PagedHits(hits + page.hits, scanned + page.scanned, page.next, page.failed)
}

/**
 * Search hits and whether the current query has not run yet. [truncated]:
 * only the newest [scanned] messages were searched, and [loadMore] searches
 * the next page; [loadingMore] while it runs.
 */
data class SearchState<T>(
    val hits: List<T>,
    val pending: Boolean,
    val scanned: Int = 0,
    val truncated: Boolean = false,
    val loadingMore: Boolean = false,
    val loadMore: () -> Unit = {},
    val failed: Boolean = false,
)

/** Wait after the last keystroke: each query decrypts message bodies. */
const val SEARCH_DEBOUNCE_MS = 250L

/**
 * Runs [search] for [query] after [SEARCH_DEBOUNCE_MS] of quiet. [key]
 * scopes the results (a chat): changing it drops them.
 *
 * TASK-190: the search screens said "nothing found" during the debounce and
 * the query. [SearchState.pending] stays true until the current query has
 * run, so an empty result is only claimed once it is known.
 *
 * [search] gets the query and a cursor: `null` for the first page, then the
 * previous page's `next` when the user asks to search further.
 */
@Composable
fun <T, C> rememberSearch(
    query: String,
    key: Any? = Unit,
    search: suspend (String, C?) -> PagedHits<T, C>,
): SearchState<T> {
    val q = query.trim()
    var found by remember(key) { mutableStateOf(PagedHits<T, C>()) }
    var searchedFor by remember(key) { mutableStateOf("") }
    var loadingMore by remember(key) { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    LaunchedEffect(q, key) {
        found = if (q.isBlank()) {
            PagedHits()
        } else {
            delay(SEARCH_DEBOUNCE_MS)
            search(q, null)
        }
        searchedFor = q
    }
    val loadMore: () -> Unit = {
        val cursor = found.next
        if (cursor != null && !loadingMore && searchedFor == q) {
            loadingMore = true
            scope.launch {
                try {
                    val page = search(q, cursor)
                    // A new query may have replaced the results meanwhile:
                    // this page continues the old one and must not join it.
                    if (searchedFor == q && found.next == cursor) found = found.append(page)
                } finally {
                    loadingMore = false
                }
            }
        }
    }
    return SearchState(
        hits = found.hits,
        pending = searchedFor != q,
        scanned = found.scanned,
        truncated = found.truncated,
        loadingMore = loadingMore,
        loadMore = loadMore,
        failed = found.failed,
    )
}

/**
 * What an empty search shows: a spinner while pending, then "nothing found",
 * and under it [SearchMoreLine] when older messages were not searched.
 */
@Composable
fun NoSearchResults(search: SearchState<*>, modifier: Modifier = Modifier) {
    Box(modifier = modifier, contentAlignment = Alignment.Center) {
        if (search.pending) {
            CircularProgressIndicator(modifier = Modifier.size(24.dp), strokeWidth = 2.dp)
        } else {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                // TASK-518 (5): a search that failed did not find nothing.
                Text(
                    stringResource(if (search.failed) R.string.search_failed else R.string.search_no_results),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodyMedium,
                )
                SearchMoreLine(search)
            }
        }
    }
}

/**
 * Under the results of a search that stopped at the page size: "results over
 * the last N messages" and the action that searches the next page. Nothing
 * once everything kept has been searched.
 */
@Composable
fun SearchMoreLine(search: SearchState<*>, modifier: Modifier = Modifier) {
    if (!search.truncated) return
    Column(
        modifier = modifier.fillMaxWidth().padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(
            pluralStringResource(R.plurals.search_scanned_last, search.scanned, search.scanned),
            color = MaterialTheme.minColors.text3,
            style = MaterialTheme.typography.bodySmall,
            textAlign = TextAlign.Center,
        )
        TextButton(onClick = search.loadMore, enabled = !search.loadingMore) {
            Text(stringResource(R.string.search_more))
        }
    }
}

/**
 * TASK-190: list keys for search hits, which carry no id of their own. Hits
 * that share a [base] key get "#2", "#3"… in order, so the keys stay unique
 * (a repeated key crashes LazyColumn) and stay with their hit while the
 * order holds — an index key moved every row on each new result.
 */
fun <T> searchKeys(hits: List<T>, base: (T) -> String): List<String> {
    val seen = HashMap<String, Int>()
    return hits.map { hit ->
        val key = base(hit)
        val n = (seen[key] ?: 0) + 1
        seen[key] = n
        if (n == 1) key else "$key#$n"
    }
}
