// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.licenses

import android.content.Context
import org.json.JSONObject

/** Where an attributed component comes from; also the screen's grouping order. */
enum class LicenseKind(val wire: String) {
    APP("app"),
    NATIVE("native"),
    RUST("rust"),
    MAVEN("maven"),
}

/** One licence file of a component, as shipped. */
data class LicenseText(val file: String, val body: String)

/** A component of the APK with its licence and the texts that go with it. */
data class LicenseEntry(
    val kind: LicenseKind,
    val name: String,
    val version: String,
    val license: String,
    val source: String,
    val note: String?,
    val texts: List<LicenseText>,
)

/**
 * Reads `assets/licenses.json`, written by `scripts/licenses.py generate` and
 * kept in step with the build by `scripts/licenses.py check` in the gate.
 * Texts are stored once and referenced by id, because most crates share a
 * handful of identical Apache-2.0 and MIT bodies.
 */
object LicenseCatalog {
    const val ASSET = "licenses.json"

    /** Blocking: reads and parses about half a megabyte. Call off the main thread. */
    fun load(context: Context): List<LicenseEntry> =
        parse(context.assets.open(ASSET).bufferedReader().use { it.readText() })

    fun parse(json: String): List<LicenseEntry> {
        val root = JSONObject(json)
        val texts = root.getJSONObject("texts")
        val kinds = LicenseKind.entries.associateBy { it.wire }
        val entries = root.getJSONArray("entries")
        return List(entries.length()) { i ->
            val e = entries.getJSONObject(i)
            val refs = e.getJSONArray("texts")
            LicenseEntry(
                kind = kinds.getValue(e.getString("kind")),
                name = e.getString("name"),
                version = e.getString("version"),
                license = e.getString("license"),
                source = e.getString("source"),
                note = if (e.has("note")) e.getString("note") else null,
                texts = List(refs.length()) { j ->
                    val ref = refs.getJSONObject(j)
                    LicenseText(ref.getString("file"), texts.getString(ref.getString("id")))
                },
            )
        }
    }
}
