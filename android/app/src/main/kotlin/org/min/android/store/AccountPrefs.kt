// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import org.min.android.security.LockStore

/**
 * TASK-732: which keys of `min_prefs` belong to the account rather than to
 * this phone, and what a restore does with them.
 *
 * A restore replaces the account's store, but these keys live beside it in
 * the phone's prefs, and they name the account's peers, groups and channels:
 * pins, mutes, hidden channels, group names and members, the own profile,
 * the senders of offered files, the address book, the owed phrase check. A
 * restore of another account used to carry them into it, a restart too.
 *
 * Everything else in `min_prefs` is the phone's: how it reaches the network
 * (transports, node addresses, the delivery node and the nodes heard), how
 * Min looks and behaves on it (theme, file limits, notifications, the privacy
 * switches set on it), the app lock and its throttles, the diagnostics.
 * TASK-746: a backup carries the account's settings ([AccountSettings]):
 * the privacy switches and the nodes too, so a restore of a backup that
 * holds them takes them from it; one made before leaves them to the phone. The
 * account pointers, the recovery blob and the key are the restore's own: it
 * writes them itself ([org.min.android.recovery.BackupRestore]).
 *
 * The names are the stores' own; `AccountPrefsTest` writes through each
 * store and checks every key it leaves is named here.
 */
object AccountPrefs {

    /** Account keys named whole. */
    private val ACCOUNT_KEYS = setOf(
        "chats.pinned", // ChatPinStore
        "chats.muted", // ChatMuteStore
        "channels.hidden", // ChannelHideStore
        "groups.index", // GroupStore
        "groups.pending_names.queue", // GroupStore
        "files.offered", // FileDoneNotice
        "phrase_check_pending", // PhraseCheckFlag
    )

    /** Account keys by family: `group.<gid>.*` (GroupStore), `profile.<name>.*` (ProfileStore). */
    private val ACCOUNT_PREFIXES = listOf("group.", "profile.")

    /** The address book's list ([ContactStore]). */
    private const val CONTACTS_KEY = "contacts.list"

    /** The address book's records, `contact.<address>.*` ([ContactStore]). */
    private const val CONTACT_PREFIX = "contact."

    /** Whether [key] is the address book's; a backup carries it (TASK-568). */
    fun isContactKey(key: String): Boolean = key == CONTACTS_KEY || key.startsWith(CONTACT_PREFIX)

    /** Whether [key] holds the account's own data rather than the phone's. */
    fun isAccountKey(key: String): Boolean =
        key in ACCOUNT_KEYS || ACCOUNT_PREFIXES.any { key.startsWith(it) } || isContactKey(key)

    /**
     * After a restore applied: the account keys among [keys] go when the
     * restored account ([restored], its address) is not the one the phone
     * held ([former]; `null` when there was none or it could not be read,
     * which counts as another). The address book stays when the backup's own
     * was put in place ([contactsRestored]); without one it goes too. So do
     * the settings the backup's snapshot put in place ([settingsRestored],
     * TASK-746). The same account keeps everything. One commit.
     *
     * @return false when the disk refused the write.
     */
    fun afterRestore(
        keys: Set<String>,
        store: LockStore,
        former: String?,
        restored: String,
        contactsRestored: Boolean,
        settingsRestored: Boolean = false,
    ): Boolean {
        if (former != null && former.equals(restored, ignoreCase = true)) return true
        val gone = keys.filter {
            isAccountKey(it) &&
                !(contactsRestored && isContactKey(it)) &&
                !(settingsRestored && AccountSettings.isCarried(it))
        }
        if (gone.isEmpty()) return true
        return store.write(strings = gone.associateWith { null })
    }
}
