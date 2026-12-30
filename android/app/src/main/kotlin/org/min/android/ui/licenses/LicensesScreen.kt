// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.licenses

import androidx.compose.ui.semantics.Role
import androidx.activity.compose.BackHandler
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.minColors

private sealed interface CatalogState {
    data object Loading : CatalogState
    data object Failed : CatalogState
    data class Ready(val entries: List<LicenseEntry>) : CatalogState
}

/**
 * Settings → About → Licences: every component the APK ships, grouped by
 * origin, and the full licence texts of the one the user opens. The list
 * comes from the generated asset, not from code, so it cannot drift from the
 * build without the gate noticing (`scripts/licenses.py check`).
 */
@Composable
fun LicensesScreen(onBack: () -> Unit) {
    val ctx = LocalContext.current
    val state by produceState<CatalogState>(CatalogState.Loading) {
        value = withContext(Dispatchers.IO) {
            runCatching { LicenseCatalog.load(ctx) }
                .fold({ CatalogState.Ready(it) }, { CatalogState.Failed })
        }
    }
    // Index into the catalog, so the open text survives rotation.
    var openIndex by rememberSaveable { mutableStateOf<Int?>(null) }
    val entries = (state as? CatalogState.Ready)?.entries
    val open = openIndex?.let { entries?.getOrNull(it) }
    BackHandler(enabled = openIndex != null) { openIndex = null }
    // TASK-719 (design audit #19): held here, above the list that leaves
    // while a licence is open, so Back returns to the same place.
    val listState = rememberLazyListState()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        if (open != null) {
            ScreenHeader(
                title = open.name,
                subtitle = open.version.ifEmpty { null },
                onBack = { openIndex = null },
            )
            LicenseDetail(open)
            return@Column
        }
        ScreenHeader(title = stringResource(R.string.about_license_title), onBack = onBack)
        when (val s = state) {
            CatalogState.Loading -> Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                CircularProgressIndicator()
            }
            CatalogState.Failed -> Text(
                stringResource(R.string.licenses_error),
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(MinSpacing.s16),
            )
            is CatalogState.Ready -> LicensesList(s.entries, listState, onOpen = { openIndex = it })
        }
    }
}

@Composable
private fun LicensesList(entries: List<LicenseEntry>, state: LazyListState, onOpen: (Int) -> Unit) {
    val groups = entries.withIndex().groupBy { it.value.kind }
    LazyColumn(state = state, modifier = Modifier.fillMaxSize()) {
        item {
            Text(
                stringResource(R.string.licenses_intro),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8),
            )
        }
        for (kind in LicenseKind.entries) {
            val group = groups[kind] ?: continue
            item(key = kind.wire) { GroupHeader(kind, group.size) }
            items(group, key = { it.index }) { (index, entry) ->
                EntryRow(entry, onClick = { onOpen(index) })
            }
        }
    }
}

@Composable
private fun GroupHeader(kind: LicenseKind, count: Int) {
    val title = stringResource(
        when (kind) {
            LicenseKind.APP -> R.string.licenses_group_app
            LicenseKind.NATIVE -> R.string.licenses_group_native
            LicenseKind.RUST -> R.string.licenses_group_rust
            LicenseKind.MAVEN -> R.string.licenses_group_maven
        },
    )
    Text(
        stringResource(R.string.licenses_group_header, title, count),
        color = MaterialTheme.minColors.text2,
        style = MaterialTheme.typography.labelLarge,
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = MinSpacing.s16, end = MinSpacing.s16, top = MinSpacing.s20, bottom = MinSpacing.s8)
            .semantics { heading() },
    )
}

/** Two-line row: Maven coordinates are long and their tail is what tells them apart. */
@Composable
private fun EntryRow(entry: LicenseEntry, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .clickable(role = Role.Button, onClick = onClick)
            .heightIn(min = MinDimens.touchTarget)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                entry.name,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.labelLarge,
            )
            Text(
                if (entry.version.isEmpty()) {
                    entry.license
                } else {
                    stringResource(R.string.licenses_row_sub, entry.version, entry.license)
                },
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
            )
        }
        // TASK-719 (design audit #46): the 18 dp chevron of every other row.
        Icon(MinIcons.Chevron, contentDescription = null, tint = MaterialTheme.minColors.text3, modifier = Modifier.size(18.dp))
    }
}

@Composable
private fun LicenseDetail(entry: LicenseEntry) {
    SelectionContainer {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(MinSpacing.s16),
            verticalArrangement = Arrangement.spacedBy(MinSpacing.s8),
        ) {
            Text(
                entry.license,
                color = MaterialTheme.colorScheme.onBackground,
                style = MaterialTheme.typography.titleSmall,
            )
            Text(
                stringResource(R.string.licenses_source, entry.source),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
            )
            entry.note?.let {
                Text(
                    it,
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            for (text in entry.texts) {
                Text(
                    text.file,
                    color = MaterialTheme.colorScheme.onBackground,
                    style = MaterialTheme.typography.labelLarge,
                    modifier = Modifier
                        .padding(top = MinSpacing.s12)
                        .semantics { heading() },
                )
                Text(
                    text.body,
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
    }
}

private val previewEntries = listOf(
    LicenseEntry(
        LicenseKind.APP, "Min", "", "Apache-2.0", "LICENSE", null,
        listOf(LicenseText("LICENSE", "Apache License\nVersion 2.0, January 2004")),
    ),
    LicenseEntry(
        LicenseKind.NATIVE, "SQLCipher", "0.38.2", "BSD-3-Clause AND blessing",
        "libsqlite3-sys 0.38.2",
        "Bundled by libsqlite3-sys and statically linked: the SQLite amalgamation, " +
            "which is in the public domain, plus Zetetic's encryption layer.",
        listOf(LicenseText("LICENSE", "Copyright (c) 2008-2020 Zetetic LLC\nAll rights reserved.")),
    ),
    LicenseEntry(
        LicenseKind.RUST, "tokio", "1.53.1", "MIT", "https://github.com/tokio-rs/tokio", null,
        listOf(LicenseText("LICENSE", "MIT License\n\nCopyright (c) Tokio Contributors")),
    ),
    LicenseEntry(
        LicenseKind.MAVEN, "androidx.lifecycle:lifecycle-viewmodel-savedstate-android", "2.11.0",
        "Apache-2.0", "https://mvnrepository.com/", null,
        listOf(LicenseText("Apache-2.0 (standard text)", "Apache License")),
    ),
)

@MinPreviews
@Composable
private fun LicensesListPreview() {
    MinPreviewSurface { LicensesList(previewEntries, rememberLazyListState(), onOpen = {}) }
}

@MinPreviews
@Composable
private fun LicenseDetailPreview() {
    MinPreviewSurface { LicenseDetail(previewEntries[1]) }
}
