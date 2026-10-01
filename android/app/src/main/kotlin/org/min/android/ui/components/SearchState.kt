// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import org.min.android.R
import org.min.android.ui.theme.minColors

/** Search hits and whether the current query has not run yet. */
data class SearchState<T>(val hits: List<T>, val pending: Boolean)

/** Wait after the last keystroke: each query decrypts message bodies. */
const val SEARCH_DEBOUNCE_MS = 250L

/**
 * Runs [search] for [query] after [SEARCH_DEBOUNCE_MS] of quiet. [key]
 * scopes the results (a chat): changing it drops them.
 *
 * TASK-190: the search screens said "nothing found" during the debounce and
 * the query. [SearchState.pending] stays true until the current query has
 * run, so an empty result is only claimed once it is known.
 */
@Composable
fun <T> rememberSearch(query: String, key: Any? = Unit, search: suspend (String) -> List<T>): SearchState<T> {
    val q = query.trim()
    var hits by remember(key) { mutableStateOf<List<T>>(emptyList()) }
    var searchedFor by remember(key) { mutableStateOf("") }
    LaunchedEffect(q, key) {
        if (q.isBlank()) {
            hits = emptyList()
        } else {
            delay(SEARCH_DEBOUNCE_MS)
            hits = search(q)
        }
        searchedFor = q
    }
    return SearchState(hits, pending = searchedFor != q)
}

/** What an empty search shows: a spinner while [pending], then "nothing found". */
@Composable
fun NoSearchResults(pending: Boolean, modifier: Modifier = Modifier) {
    Box(modifier = modifier, contentAlignment = Alignment.Center) {
        if (pending) {
            CircularProgressIndicator(modifier = Modifier.size(24.dp), strokeWidth = 2.dp)
        } else {
            Text(
                stringResource(R.string.search_no_results),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodyMedium,
            )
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
