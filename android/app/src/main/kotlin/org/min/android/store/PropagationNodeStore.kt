// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

/**
 * `PROP-ACK-MVP`: device-local index of propagation nodes heard via announce
 * (`NodeEvent.PropagationNodeAnnounced`). Same csv-index primitive as
 * [GroupStore] (`pn.index` + add-to-index) — NOT [ContactStore]: a
 * propagation node is not a chat contact (different entity, different
 * lifecycle: a node leaves only by [forget], there is no TTL). Reuses the [ContactPrefs] interface
 * (the same sealing seam via `SealingContactPrefs`), backed by a separate
 * instance from [ContactStore].
 *
 * Persisted so the list is not empty right after an app restart: Rust-side
 * `known_dest` (SQLite) does not carry `app_data`, so `path_table` warmed
 * from disk does not carry the visiting card until the next live announce.
 */
class PropagationNodeStore(private val prefs: ContactPrefs) {

    private fun norm(hash: String) = hash.trim().lowercase()
    private fun nameKey(hash: String) = "pn.$hash.name"
    private fun costKey(hash: String) = "pn.$hash.stamp_cost"
    private fun enabledKey(hash: String) = "pn.$hash.enabled"
    private fun seenAtKey(hash: String) = "pn.$hash.last_seen_ms"
    private val indexKey = "pn.index"

    /** All known propagation nodes (announce-derived metadata). */
    fun known(): List<PropagationNodeInfo> = allHashes().mapNotNull { entryFor(it) }

    /** Record/update one node's visiting card. Blank hash (after trim) is a no-op. */
    fun record(hash: String, name: String, stampCost: Int, enabled: Boolean, nowMs: Long) {
        val h = norm(hash)
        if (h.isEmpty()) return
        prefs.putString(nameKey(h), name)
        prefs.putString(costKey(h), stampCost.toString())
        prefs.putString(enabledKey(h), if (enabled) "1" else "0")
        prefs.putString(seenAtKey(h), nowMs.toString())
        addToIndex(h)
    }

    /** TASK-930: drops one node's card; its next announce records it anew. */
    fun forget(hash: String) {
        val h = norm(hash)
        prefs.putString(indexKey, (allHashes() - h).joinToString(","))
        listOf(nameKey(h), costKey(h), enabledKey(h), seenAtKey(h)).forEach(prefs::remove)
    }

    private fun entryFor(hash: String): PropagationNodeInfo? {
        val seenAt = prefs.getString(seenAtKey(hash))?.toLongOrNull() ?: return null
        val cost = prefs.getString(costKey(hash))?.toIntOrNull() ?: 0
        val enabled = prefs.getString(enabledKey(hash)) == "1"
        val name = prefs.getString(nameKey(hash)) ?: ""
        return PropagationNodeInfo(
            destinationHashHex = hash,
            name = name,
            stampCost = cost,
            enabled = enabled,
            lastSeenMs = seenAt,
        )
    }

    private fun allHashes(): List<String> {
        val csv = prefs.getString(indexKey) ?: return emptyList()
        return csv.split(',').filter { it.isNotBlank() }
    }

    private fun addToIndex(hash: String) {
        val current = LinkedHashSet(allHashes())
        if (current.add(hash)) {
            prefs.putString(indexKey, current.joinToString(","))
        }
    }
}

/** One persisted propagation-node entry (announce-derived metadata). */
data class PropagationNodeInfo(
    val destinationHashHex: String,
    val name: String,
    val stampCost: Int,
    val enabled: Boolean,
    val lastSeenMs: Long,
)
