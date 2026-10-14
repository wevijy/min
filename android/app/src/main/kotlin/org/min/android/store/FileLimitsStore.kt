// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import android.content.SharedPreferences
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import uniffi.min_ffi.FileLimits
import uniffi.min_ffi.FileUploadMode

/**
 * TASK-334: the device's file limits, the "Data and storage" screen's
 * backing. Not secret, so plain `SharedPreferences`, like [InterfaceStore].
 *
 * One source: the defaults are the node's own (`fileLimitsDefault()`,
 * passed in as [defaults]), and [limits] is both what the UI checks before
 * a send and what [org.min.android.MinApp.pushFileLimitsAsync] gives the
 * node. Kotlin holds no number of its own.
 *
 * Auto-download is a switch over a threshold, as in Telegram: off sends the
 * node a threshold of 0, so every file waits for a tap; the threshold the
 * user chose is kept for when it is switched back on.
 */
class FileLimitsStore(private val prefs: SharedPreferences, private val defaults: FileLimits) {

    private var _autoDownload by mutableStateOf(prefs.getBoolean(KEY_AUTO_ON, true))

    /** Files up to [autoDownloadBytes] download without a tap. */
    val autoDownload: Boolean get() = _autoDownload

    private var _autoDownloadBytes by mutableStateOf(load(KEY_AUTO_BYTES, defaults.autoDownloadBytes))

    /** The auto-download threshold the user chose, kept while the switch is off. */
    val autoDownloadBytes: ULong get() = _autoDownloadBytes

    private var _maxSendBytes by mutableStateOf(load(KEY_MAX_SEND, defaults.maxSendBytes))
    private var _maxDownloadBytes by mutableStateOf(load(KEY_MAX_DOWNLOAD, defaults.maxDownloadBytes))
    private var _slowEtaSecs by mutableStateOf(load(KEY_SLOW_ETA, defaults.slowEtaSecs))
    private var _keepFilesSecs by mutableStateOf(load(KEY_KEEP_FILES, defaults.keepFilesSecs))
    private var _senderHoldSecs by mutableStateOf(load(KEY_SENDER_HOLD, defaults.senderHoldSecs))
    private var _upload by mutableStateOf(
        prefs.getString(KEY_UPLOAD, null)
            ?.let { name -> FileUploadMode.entries.firstOrNull { it.name == name } }
            ?: defaults.upload,
    )

    /** What the node is given and the UI checks against. */
    val limits: FileLimits
        get() = FileLimits(
            maxSendBytes = _maxSendBytes,
            maxDownloadBytes = _maxDownloadBytes,
            autoDownloadBytes = if (_autoDownload) _autoDownloadBytes else 0uL,
            slowEtaSecs = _slowEtaSecs,
            keepFilesSecs = _keepFilesSecs,
            senderHoldSecs = _senderHoldSecs,
            upload = _upload,
        )

    /** The node's defaults, for the screen's "default" marks. */
    val nodeDefaults: FileLimits get() = defaults

    /** A file of [size] bytes is over this device's send limit. */
    fun refusesSend(size: Long): Boolean = size >= 0 && size.toULong() > limits.maxSendBytes

    fun setAutoDownload(on: Boolean) {
        _autoDownload = on
        prefs.edit().putBoolean(KEY_AUTO_ON, on).apply()
    }

    fun setAutoDownloadBytes(bytes: ULong) {
        _autoDownloadBytes = bytes
        save(KEY_AUTO_BYTES, bytes)
    }

    fun setMaxSendBytes(bytes: ULong) {
        _maxSendBytes = bytes
        save(KEY_MAX_SEND, bytes)
    }

    fun setMaxDownloadBytes(bytes: ULong) {
        _maxDownloadBytes = bytes
        save(KEY_MAX_DOWNLOAD, bytes)
    }

    fun setSlowEtaSecs(secs: ULong) {
        _slowEtaSecs = secs
        save(KEY_SLOW_ETA, secs)
    }

    /** TASK-338: "Keep files"; 0 keeps them until the user frees them. */
    fun setKeepFilesSecs(secs: ULong) {
        _keepFilesSecs = secs
        save(KEY_KEEP_FILES, secs)
    }

    /** TASK-338: how long a sent file waits for a recipient that has not downloaded it. */
    fun setSenderHoldSecs(secs: ULong) {
        _senderHoldSecs = secs
        save(KEY_SENDER_HOLD, secs)
    }

    /** TASK-336: when a sent file goes up to the propagation node. */
    fun setUpload(mode: FileUploadMode) {
        _upload = mode
        prefs.edit().putString(KEY_UPLOAD, mode.name).apply()
    }

    private fun load(key: String, default: ULong): ULong =
        if (prefs.contains(key)) prefs.getLong(key, 0L).toULong() else default

    private fun save(key: String, value: ULong) {
        prefs.edit().putLong(key, value.toLong()).apply()
    }

    companion object {
        const val KEY_AUTO_ON = "files_auto_download_on"
        const val KEY_AUTO_BYTES = "files_auto_download_bytes"
        const val KEY_MAX_SEND = "files_max_send_bytes"
        const val KEY_MAX_DOWNLOAD = "files_max_download_bytes"
        const val KEY_SLOW_ETA = "files_slow_eta_secs"
        const val KEY_KEEP_FILES = "files_keep_secs"
        const val KEY_SENDER_HOLD = "files_sender_hold_secs"
        const val KEY_UPLOAD = "files_upload_mode"

        private val MIB = 1uL shl 20
        private val GIB = 1uL shl 30

        /** Auto-download thresholds the screen offers. */
        val AUTO_DOWNLOAD_CHOICES = listOf(1uL * MIB, 4uL * MIB, 16uL * MIB, 64uL * MIB, 256uL * MIB)

        /** Send and download caps the screen offers. */
        val MAX_FILE_CHOICES = listOf(64uL * MIB, 256uL * MIB, 1uL * GIB)

        /** "Ask to continue above" choices, seconds. */
        val SLOW_ETA_CHOICES = listOf(10uL * 60uL, 30uL * 60uL, 60uL * 60uL, 3uL * 60uL * 60uL)

        private val DAY = 24uL * 60uL * 60uL

        /** "Keep files" choices, seconds: 3 days, a week, a month, forever (0). */
        val KEEP_FILES_CHOICES = listOf(3uL * DAY, 7uL * DAY, 30uL * DAY, 0uL)

        /** How long a sent file waits for its recipient, seconds. */
        val SENDER_HOLD_CHOICES = listOf(7uL * DAY, 30uL * DAY, 90uL * DAY)

        /** "Upload files to the node" choices, in the screen's order. */
        val UPLOAD_CHOICES = listOf(
            FileUploadMode.AUTO,
            FileUploadMode.NOT_OVER_BLE,
            FileUploadMode.BUTTON_ONLY,
            FileUploadMode.NEVER,
        )
    }
}
