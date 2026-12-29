// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import android.content.SharedPreferences
import org.min.android.MinApp

/** TASK-746: the key the account settings' snapshot lives under in the store. */
const val SETTINGS_SNAPSHOT_KEY = "android.settings"

/**
 * TASK-746 (decided 2026-12-14): the settings that belong to the account travel
 * in its backup, as the address book does (TASK-568), and a restore takes
 * them from it, under the same account or another, on this phone or a new
 * one:
 * - the privacy switches: read receipts, "typing", the asks not to
 *   screenshot and not to forward;
 * - the nodes: the saved node addresses, which of them are in use
 *   (TASK-931) and the chosen delivery node ("we keep them like contacts");
 * - pins, muted chats, hidden channels, groups, the own profile.
 *
 * A backup made before carries no snapshot, and the restore then does what
 * it did ([AccountPrefs.afterRestore]): the switches and the nodes stay with
 * the phone, the rest of the account's goes with another account.
 *
 * The string values are read through the sealed prefs ([sealed]), so the
 * snapshot holds them open; the store seals the snapshot itself, and
 * [restoreSnapshot] seals them again under this phone's key. The switches
 * are plain booleans in [prefs].
 */
object AccountSettings {

    /** The privacy switches (`MinApp`), booleans. */
    val SWITCH_KEYS = listOf(
        MinApp.KEY_SEND_READ_RECEIPTS,
        MinApp.KEY_SEND_TYPING,
        MinApp.KEY_ASK_NOSS,
        MinApp.KEY_ASK_NO_FORWARD,
    )

    /**
     * TASK-810: switches a backup of an earlier version may carry and this
     * one no longer has (the photo metadata switch). They count toward the
     * snapshot's bound, so such a backup still restores, and are skipped.
     */
    private val RETIRED_SWITCH_KEYS = listOf(MinApp.KEY_STRIP_PHOTO_METADATA)

    /** The nodes (`MinApp`), sealed strings. */
    private val NODE_KEYS = setOf(MinApp.KEY_NODE_ADDRS, MinApp.KEY_ACTIVE_NODES, MinApp.KEY_PROP_NODE)

    /** The account's own named whole: pins, mutes, hidden channels, the group index and its queue. */
    private val ACCOUNT_KEYS = setOf(
        "chats.pinned",
        "chats.muted",
        "channels.hidden",
        "groups.index",
        "groups.pending_names.queue",
    )

    /** `group.<gid>.*` (GroupStore), `profile.*` (ProfileStore, the profile tagged by name). */
    private val ACCOUNT_PREFIXES = listOf("group.", "profile.")

    /** Whether [key] is a sealed string the snapshot carries. */
    fun isCarriedString(key: String): Boolean =
        key in NODE_KEYS || key in ACCOUNT_KEYS || ACCOUNT_PREFIXES.any { key.startsWith(it) }

    /** Whether [key] is one the snapshot carries and a restore with it sets. */
    fun isCarried(key: String): Boolean = key in SWITCH_KEYS || isCarriedString(key)

    /**
     * The carried settings of [prefs] as bytes for the backup of [account]
     * (`NodeApi.accountStateSet`). TASK-773: the profile goes under the
     * account's name ([ProfileStore.portable]), not under this phone's tag;
     * the profiles of other accounts do not go.
     */
    fun snapshot(prefs: SharedPreferences, sealed: ContactPrefs, account: String): ByteArray {
        val strings = (
            sealed.keys().filter { isCarriedString(it) && !it.startsWith(PROFILE_PREFIX) }
                .mapNotNull { k -> sealed.getString(k)?.let { k to it } } +
                ProfileStore(sealed).portable(account)
            ).sortedBy { it.first }
        val switches = SWITCH_KEYS.filter(prefs::contains).map { it to prefs.getBoolean(it, false) }
        val out = java.io.ByteArrayOutputStream()
        java.io.DataOutputStream(out).use { data ->
            data.writeByte(SNAPSHOT_VERSION)
            data.writeInt(strings.size)
            for ((k, v) in strings) {
                writeText(data, k)
                writeText(data, v)
            }
            data.writeInt(switches.size)
            for ((k, v) in switches) {
                writeText(data, k)
                data.writeBoolean(v)
            }
        }
        return out.toByteArray()
    }

    /**
     * Put back what [snapshot] took: every carried key becomes the
     * snapshot's, one it does not hold is removed (a switch then reads its
     * default, as on a fresh install). How many values were written; a key
     * that is not carried is skipped. `null` when the snapshot was not
     * applied, nothing changed: a cut one, or one of a layout this build does
     * not read.
     */
    fun restoreSnapshot(bytes: ByteArray, prefs: SharedPreferences, sealed: ContactPrefs): Int? {
        val (strings, switches) = runCatching {
            java.io.DataInputStream(bytes.inputStream()).use { data ->
                require(data.readByte().toInt() == SNAPSHOT_VERSION)
                val n = data.readInt()
                require(n in 0..SNAPSHOT_MAX_ENTRIES)
                val strings = List(n) { readText(data) to readText(data) }
                val m = data.readInt()
                require(m in 0..SWITCH_KEYS.size + RETIRED_SWITCH_KEYS.size)
                val switches = List(m) { readText(data) to data.readBoolean() }
                require(data.read() == -1)
                strings to switches
            }
        }.getOrElse { return null }
        val ours = strings.filter { (k, _) -> isCarriedString(k) }
        val oursSwitches = switches.filter { (k, _) -> k in SWITCH_KEYS }
        val kept = ours.mapTo(HashSet()) { it.first }
        for (k in sealed.keys().filter(::isCarriedString)) if (k !in kept) sealed.remove(k)
        for ((k, v) in ours) sealed.putString(k, v)
        // TASK-773: the profile came under the name; its keys move to the tag.
        ProfileStore(sealed).moveNamedKeys()
        val edit = prefs.edit()
        for (k in SWITCH_KEYS) edit.remove(k)
        for ((k, v) in oursSwitches) edit.putBoolean(k, v)
        // TASK-931: on exactly when a node is in use, as [MinApp.tcpOn] is kept.
        edit.putBoolean(MinApp.KEY_TCP_ON, ours.any { (k, v) -> k == MinApp.KEY_ACTIVE_NODES && v.isNotBlank() })
        edit.apply()
        return ours.size + oursSwitches.size
    }

    private const val PROFILE_PREFIX = "profile."

    /** The layout of [snapshot]; another one is not read. */
    private const val SNAPSHOT_VERSION = 1

    /** A cap against a corrupt count. */
    private const val SNAPSHOT_MAX_ENTRIES = 1_000_000

    private fun writeText(data: java.io.DataOutputStream, text: String) {
        val bytes = text.toByteArray(Charsets.UTF_8)
        data.writeInt(bytes.size)
        data.write(bytes)
    }

    private fun readText(data: java.io.DataInputStream): String {
        val n = data.readInt()
        require(n in 0..data.available())
        return ByteArray(n).also { data.readFully(it) }.toString(Charsets.UTF_8)
    }
}
