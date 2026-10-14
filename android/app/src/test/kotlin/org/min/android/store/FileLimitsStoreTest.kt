// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import android.content.SharedPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.min_ffi.FileLimits
import uniffi.min_ffi.FileUploadMode

/** In-memory [SharedPreferences] for a plain-JVM test. */
private class MemPrefs : SharedPreferences {
    val map = HashMap<String, Any?>()

    override fun getAll(): MutableMap<String, *> = map
    override fun getString(key: String, defValue: String?) = map[key] as String? ?: defValue
    override fun getStringSet(key: String, defValues: MutableSet<String>?) = defValues
    override fun getInt(key: String, defValue: Int) = map[key] as Int? ?: defValue
    override fun getLong(key: String, defValue: Long) = map[key] as Long? ?: defValue
    override fun getFloat(key: String, defValue: Float) = map[key] as Float? ?: defValue
    override fun getBoolean(key: String, defValue: Boolean) = map[key] as Boolean? ?: defValue
    override fun contains(key: String) = map.containsKey(key)
    override fun registerOnSharedPreferenceChangeListener(l: SharedPreferences.OnSharedPreferenceChangeListener?) = Unit
    override fun unregisterOnSharedPreferenceChangeListener(l: SharedPreferences.OnSharedPreferenceChangeListener?) = Unit

    override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
        override fun putString(key: String, value: String?) = apply { map[key] = value }
        override fun putStringSet(key: String, values: MutableSet<String>?) = apply { map[key] = values }
        override fun putInt(key: String, value: Int) = apply { map[key] = value }
        override fun putLong(key: String, value: Long) = apply { map[key] = value }
        override fun putFloat(key: String, value: Float) = apply { map[key] = value }
        override fun putBoolean(key: String, value: Boolean) = apply { map[key] = value }
        override fun remove(key: String) = apply { map.remove(key) }
        override fun clear() = apply { map.clear() }
        override fun commit() = true
        override fun apply() = Unit
    }
}

/**
 * TASK-334 AC #3: the limits the UI checks and the limits the node gets come
 * from one source — the node's defaults, then what the user chose.
 */
class FileLimitsStoreTest {

    /** The Rust defaults, read off `file_policy.rs` as `BoundedReadTest` does. */
    private val rust: FileLimits by lazy {
        val src = java.io.File("../../crates/min-node/src/file_policy.rs").readText()
        fun const(name: String): ULong {
            val expr = src.substringAfter("pub const $name: u64 = ").substringBefore(";")
            return when {
                "<<" in expr -> expr.split("<<").map { it.trim().toULong() }
                    .let { (a, b) -> a shl b.toInt() }
                else -> expr.split("*").map { it.trim().toULong() }.reduce { a, b -> a * b }
            }
        }
        // TASK-336: the `#[default]` variant of `UploadMode`, by name.
        val upload = src.substringAfter("pub enum UploadMode").substringAfter("#[default]")
            .substringBefore(",").trim()
            .replace(Regex("([a-z])([A-Z])"), "$1_$2").uppercase()
        FileLimits(
            maxSendBytes = const("DEFAULT_MAX_FILE_BYTES"),
            maxDownloadBytes = const("DEFAULT_MAX_FILE_BYTES"),
            autoDownloadBytes = const("DEFAULT_AUTO_DOWNLOAD_BYTES"),
            slowEtaSecs = const("DEFAULT_SLOW_ETA_SECS"),
            keepFilesSecs = const("DEFAULT_KEEP_FILES_SECS"),
            senderHoldSecs = const("DEFAULT_SENDER_HOLD_SECS"),
            upload = FileUploadMode.valueOf(upload),
        )
    }

    @Test
    fun untouched_limits_are_the_nodes_defaults() {
        val store = FileLimitsStore(MemPrefs(), rust)
        assertEquals(rust, store.limits)
        assertTrue(store.autoDownload)
    }

    @Test
    fun the_screen_offers_the_nodes_defaults() {
        // A default the screen cannot show would read as "nothing selected".
        assertTrue(rust.autoDownloadBytes in FileLimitsStore.AUTO_DOWNLOAD_CHOICES)
        assertTrue(rust.maxSendBytes in FileLimitsStore.MAX_FILE_CHOICES)
        assertTrue(rust.maxDownloadBytes in FileLimitsStore.MAX_FILE_CHOICES)
        assertTrue(rust.slowEtaSecs in FileLimitsStore.SLOW_ETA_CHOICES)
        assertTrue(rust.keepFilesSecs in FileLimitsStore.KEEP_FILES_CHOICES)
        assertTrue(rust.senderHoldSecs in FileLimitsStore.SENDER_HOLD_CHOICES)
        assertTrue(rust.upload in FileLimitsStore.UPLOAD_CHOICES)
    }

    /** TASK-336: the upload mode reaches the node and survives a reopen; the default is "not over BLE". */
    @Test
    fun the_upload_mode_goes_to_the_node() {
        assertEquals(FileUploadMode.NOT_OVER_BLE, rust.upload)
        val prefs = MemPrefs()
        val store = FileLimitsStore(prefs, rust)
        assertEquals(FileUploadMode.entries.toSet(), FileLimitsStore.UPLOAD_CHOICES.toSet())
        store.setUpload(FileUploadMode.BUTTON_ONLY)
        assertEquals(FileUploadMode.BUTTON_ONLY, store.limits.upload)
        assertEquals(FileUploadMode.BUTTON_ONLY, FileLimitsStore(prefs, rust).limits.upload)
        prefs.map[FileLimitsStore.KEY_UPLOAD] = "GONE"
        assertEquals(rust.upload, FileLimitsStore(prefs, rust).limits.upload)
    }

    /** TASK-338: the keep period and the hold reach the node and survive a reopen. */
    @Test
    fun keep_files_and_the_hold_go_to_the_node() {
        val prefs = MemPrefs()
        val store = FileLimitsStore(prefs, rust)
        val week = FileLimitsStore.KEEP_FILES_CHOICES.first { it != 0uL && it != rust.keepFilesSecs }
        val hold = FileLimitsStore.SENDER_HOLD_CHOICES.first { it != rust.senderHoldSecs }
        store.setKeepFilesSecs(week)
        store.setSenderHoldSecs(hold)
        val reopened = FileLimitsStore(prefs, rust).limits
        assertEquals(week, reopened.keepFilesSecs)
        assertEquals(hold, reopened.senderHoldSecs)
    }

    @Test
    fun the_send_check_and_the_node_read_the_same_cap() {
        val prefs = MemPrefs()
        val store = FileLimitsStore(prefs, rust)
        val cap = FileLimitsStore.MAX_FILE_CHOICES.first()
        store.setMaxSendBytes(cap)
        assertEquals(cap, store.limits.maxSendBytes)
        assertFalse(store.refusesSend(cap.toLong()))
        assertTrue(store.refusesSend(cap.toLong() + 1))
        assertEquals(cap, FileLimitsStore(prefs, rust).limits.maxSendBytes)
    }

    @Test
    fun auto_download_off_gives_the_node_zero_and_keeps_the_threshold() {
        val prefs = MemPrefs()
        val store = FileLimitsStore(prefs, rust)
        store.setAutoDownloadBytes(FileLimitsStore.AUTO_DOWNLOAD_CHOICES.last())
        store.setAutoDownload(false)
        assertEquals(0uL, store.limits.autoDownloadBytes)
        val reopened = FileLimitsStore(prefs, rust)
        assertFalse(reopened.autoDownload)
        reopened.setAutoDownload(true)
        assertEquals(FileLimitsStore.AUTO_DOWNLOAD_CHOICES.last(), reopened.limits.autoDownloadBytes)
    }
}
