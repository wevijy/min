// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-674 AC#2: the redesign moved every settings row; none may be lost on
 * the way. [BEFORE] is the table «where each row went» (§10 of the agreed
 * design page, `target/design-review/settings-v2`): one line per row and
 * setting the app had before the redesign, conditional ones included, with
 * the page it lives on now — after TASK-764 (the layout before TASK-720
 * again: the phrase, password and backup in Account, the lock in Privacy,
 * the language in Appearance; TASK-720's one list of nodes inside
 * Network). Each kept row must be a [Setting] on that page, and the screen
 * that draws the page must place it ([settingTag]); a row dropped on
 * purpose names the decision that dropped it.
 */
class SettingsPlacesTest {

    /** One row of the old settings: where it was, what it was, where it goes. */
    private class Old(val where: String, val what: String, val setting: String?, val page: SettingsPage?, val dropped: String? = null)

    private fun kept(where: String, what: String, setting: String, page: SettingsPage) = Old(where, what, setting, page)

    private companion object {
        const val HUB = "Settings"
        const val ACCOUNT = "Account & identity"
        const val RECOVERY = "Recovery & backup"
        const val PASSWORD = "Account password (screen)"
        const val BACKUP = "Backup"
        const val NET = "Network"
        const val PRIVACY = "Privacy"
        const val IFACE = "Interface"
        const val DATA = "Data and storage"
        const val ABOUT = "About"
    }

    private val BEFORE = listOf(
        kept(HUB, "profile header «Your ID, profile name»", "ACCOUNT_ENTRY", SettingsPage.HUB),
        kept(HUB, "Notifications are off (when off)", "NOTIFICATIONS_OFF_CARD", SettingsPage.HUB),
        kept(HUB, "Check your recovery phrase (when unchecked)", "PHRASE_CHECK_CARD", SettingsPage.HUB),
        kept(HUB, "Network", "NETWORK_ENTRY", SettingsPage.HUB),
        kept(HUB, "Privacy", "PRIVACY_ENTRY", SettingsPage.HUB),
        kept(HUB, "Interface", "APPEARANCE_ENTRY", SettingsPage.HUB),
        kept(HUB, "Data and storage", "DATA_ENTRY", SettingsPage.HUB),
        kept(HUB, "Recovery & backup", "BACKUP_ENTRY", SettingsPage.ACCOUNT),
        kept(HUB, "About", "ABOUT_ENTRY", SettingsPage.HUB),
        kept(HUB, "Delete all data", "DELETE_ALL", SettingsPage.ACCOUNT),
        kept("—", "(new section) Notifications", "NOTIFICATIONS_ENTRY", SettingsPage.HUB),
        kept(ACCOUNT, "Change name", "NAME", SettingsPage.ACCOUNT),
        kept(ACCOUNT, "Status (field + Save)", "STATUS", SettingsPage.ACCOUNT),
        kept(ACCOUNT, "Avatar color", "AVATAR_COLOR", SettingsPage.ACCOUNT),
        kept(ACCOUNT, "Set photo / Remove photo", "PHOTO", SettingsPage.ACCOUNT),
        // TASK-809 (decided 2026-12-16): the permanent address moved to About, behind a reveal.
        kept(ACCOUNT, "Your identifier", "OWN_ID", SettingsPage.ABOUT),
        kept(RECOVERY, "Account password", "PASSWORD_ENTRY", SettingsPage.ACCOUNT),
        kept(PASSWORD, "Change the account password", "CHANGE_PASSWORD", SettingsPage.PASSWORD),
        // The second «Log out» inside the password screen goes; logging out stays one row on Account.
        kept(PASSWORD, "Log out (the duplicate)", "LOGOUT", SettingsPage.ACCOUNT),
        kept(RECOVERY, "Backup", "BACKUP_ENTRY", SettingsPage.ACCOUNT),
        kept(RECOVERY, "Log out", "LOGOUT", SettingsPage.ACCOUNT),
        kept(BACKUP, "Recovery phrase (card)", "PHRASE_ENTRY", SettingsPage.ACCOUNT),
        kept(BACKUP, "Include files", "BACKUP_WITH_FILES", SettingsPage.BACKUP),
        kept(BACKUP, "Save as file", "BACKUP_SAVE", SettingsPage.BACKUP),
        kept(BACKUP, "Share file", "BACKUP_SHARE", SettingsPage.BACKUP),
        kept(BACKUP, "Restore from backup (and «Erase and restore»)", "BACKUP_RESTORE", SettingsPage.BACKUP),
        kept(BACKUP, "footer «file + phrase + password»", "BACKUP_NOTE", SettingsPage.BACKUP),
        kept(NET, "Wi-Fi", "WIFI", SettingsPage.NETWORK),
        kept(NET, "VPN hint (when a VPN is on)", "VPN_HINT", SettingsPage.NETWORK),
        kept(NET, "Bluetooth", "BLUETOOTH", SettingsPage.NETWORK),
        kept(NET, "Background work: battery optimization", "BATTERY", SettingsPage.NOTIFICATIONS),
        kept(NET, "Background work: autostart (Xiaomi)", "AUTOSTART", SettingsPage.NOTIFICATIONS),
        kept(NET, "Relay other people's messages", "RELAY", SettingsPage.NETWORK),
        Old(NET, "Only while charging", null, null, dropped = "TASK-811 (decided 2026-12-16): the threshold is the only battery limit"),
        kept(NET, "Battery threshold", "RELAY_THRESHOLD", SettingsPage.NETWORK),
        kept(NET, "Mobile data for others (MB per day)", "RELAY_METERED", SettingsPage.NETWORK),
        kept(NET, "Used today", "RELAY_METERED", SettingsPage.NETWORK),
        kept(NET, "Nodes for the internet: add, delete, QR", "NODES", SettingsPage.NETWORK),
        kept(NET, "Mail nodes (+ «not taking mail now»)", "NODES", SettingsPage.NETWORK),
        kept(PRIVACY, "App lock", "APP_LOCK", SettingsPage.PRIVACY),
        kept(PRIVACY, "Hide my screen", "HIDE_SCREEN", SettingsPage.PRIVACY),
        kept(PRIVACY, "«While the lock is on, the screen is always hidden»", "HIDE_SCREEN", SettingsPage.PRIVACY),
        kept(PRIVACY, "Clear copied text after 30 s / 1 min", "CLEAR_CLIPBOARD", SettingsPage.PRIVACY),
        kept(PRIVACY, "Protect chats from screenshots", "ASK_NO_SCREENSHOTS", SettingsPage.PRIVACY),
        kept(PRIVACY, "Read receipts", "READ_RECEIPTS", SettingsPage.PRIVACY),
        // TASK-834 (decided 2026-12-18): merged into Read receipts, one setting as in Telegram.
        kept(PRIVACY, "Show read receipts", "READ_RECEIPTS", SettingsPage.PRIVACY),
        kept(PRIVACY, "Typing indicator", "TYPING", SettingsPage.PRIVACY),
        kept(PRIVACY, "Ask not to forward my messages", "ASK_NO_FORWARD", SettingsPage.PRIVACY),
        kept(PRIVACY, "Background delivery", "BACKGROUND_DELIVERY", SettingsPage.NOTIFICATIONS),
        kept(PRIVACY, "Background sending", "BACKGROUND_RESEND", SettingsPage.NOTIFICATIONS),
        Old(PRIVACY, "Notification content: Name and text", null, null, dropped = "decision 2 (2026-12-09): two variants, no text"),
        kept(PRIVACY, "Notification content: Name only", "NOTIFICATION_CONTENT", SettingsPage.NOTIFICATIONS),
        kept(PRIVACY, "Notification content: Nothing", "NOTIFICATION_CONTENT", SettingsPage.NOTIFICATIONS),
        kept(PRIVACY, "Notification content: the app-lock note", "NOTIFICATION_CONTENT", SettingsPage.NOTIFICATIONS),
        kept(PRIVACY, "Blocked contacts", "BLOCKED", SettingsPage.PRIVACY),
        kept(IFACE, "Language", "LANGUAGE", SettingsPage.APPEARANCE),
        kept(IFACE, "Accent color", "ACCENT", SettingsPage.APPEARANCE),
        kept(IFACE, "Dark theme (System / Light / Dark)", "THEME", SettingsPage.APPEARANCE),
        kept(IFACE, "Chat wallpaper", "WALLPAPER", SettingsPage.APPEARANCE),
        kept(IFACE, "Text size S / M / L", "TEXT_SIZE", SettingsPage.APPEARANCE),
        kept(DATA, "Files on the device / used", "STORAGE_SUMMARY", SettingsPage.DATA),
        kept(DATA, "Waiting for recipients", "STORAGE_SUMMARY", SettingsPage.DATA),
        kept(DATA, "Clear cache", "CLEAR_CACHE", SettingsPage.DATA),
        Old(DATA, "Free anyway", null, null, dropped = "TASK-813 (decided 2026-12-17, design round 3): files waiting for recipients are not deleted here"),
        kept(DATA, "By chat", "CHATS_USAGE", SettingsPage.DATA),
        kept(DATA, "Keep files", "KEEP_FILES", SettingsPage.DATA),
        kept(DATA, "Wait for a recipient", "SENDER_HOLD", SettingsPage.DATA),
        kept(DATA, "Upload files to the node (Auto / Not BLE / By tap / Never)", "UPLOAD_MODE", SettingsPage.NETWORK),
        kept(DATA, "Download files automatically", "AUTO_DOWNLOAD", SettingsPage.DATA),
        kept(DATA, "Up to (1–256 MB)", "AUTO_DOWNLOAD_UP_TO", SettingsPage.DATA),
        kept(DATA, "Largest file to send", "MAX_SEND", SettingsPage.DATA),
        kept(DATA, "Largest file to download", "MAX_DOWNLOAD", SettingsPage.DATA),
        kept(DATA, "Ask when a download would take longer", "SLOW_ETA", SettingsPage.DATA),
        kept(ABOUT, "tagline", "VERSION", SettingsPage.ABOUT),
        kept(ABOUT, "Version, Build", "VERSION", SettingsPage.ABOUT),
        kept(ABOUT, "the five counters", "COUNTERS", SettingsPage.ABOUT),
        kept(ABOUT, "Licences", "LICENSES", SettingsPage.ABOUT),
        kept(ABOUT, "Journal for bug reports", "JOURNAL", SettingsPage.ABOUT),
        kept(ABOUT, "Share diagnostics", "SHARE_DIAGNOSTICS", SettingsPage.ABOUT),
        kept(ABOUT, "Clear journal", "CLEAR_JOURNAL", SettingsPage.ABOUT),
        Old("Chat list, long press", "Pin / Rename / Block / Delete contact", null, null, dropped = "not settings: 8.1, TASK-673"),
    )

    /**
     * Rows of the registry that are not a row of the table: the phrase's own
     * screen shows what the card inside Backup showed; TASK-813 deletes the
     * files of chats on their own and names what Data and storage does not
     * delete.
     */
    private val INSIDE = setOf(
        "SHOW_PHRASE",
        "BACKUP_CARD",
        "DELETE_CHAT_FILES",
        "KEPT_FILES",
    )

    /** The screens that draw each page; a setting of the page must be placed in one of them. */
    private val screens = mapOf(
        SettingsPage.HUB to listOf("ui/settings/SettingsScreen.kt"),
        SettingsPage.ACCOUNT to listOf("ui/identity/IdentityScreen.kt"),
        SettingsPage.PASSWORD to listOf("ui/recovery/RecoverySettingsScreen.kt"),
        SettingsPage.PHRASE to listOf("ui/backup/BackupPhraseCard.kt"),
        SettingsPage.BACKUP to listOf("ui/backup/BackupSettingsScreen.kt"),
        // TASK-764: the one node list (NodesGroup.kt) is a group of Network.
        SettingsPage.NETWORK to listOf(
            "ui/settings/NetSettingsScreen.kt",
            "ui/settings/RelayConditionsRows.kt",
            "ui/settings/NodesGroup.kt",
            "ui/settings/NodeScreen.kt",
        ),
        SettingsPage.PRIVACY to listOf("ui/privacy/PrivacySettingsScreen.kt"),
        SettingsPage.NOTIFICATIONS to listOf("ui/settings/NotificationsSettingsScreen.kt"),
        SettingsPage.DATA to listOf("ui/settings/DataStorageSettingsScreen.kt"),
        SettingsPage.APPEARANCE to listOf("ui/settings/InterfaceSettingsScreen.kt"),
        SettingsPage.ABOUT to listOf("ui/about/AboutScreen.kt"),
    )

    @Test
    fun every_setting_has_a_place() {
        // Execution proof: the whole table is read, its 81 rows as on the
        // design page (TASK-764: TASK-720's "Nodes" section is gone again).
        assertEquals("rows of the table «where each row went»", 81, BEFORE.size)

        val lost = BEFORE.filter { it.dropped == null && Setting.entries.none { s -> s.name == it.setting } }
            .map { "${it.where} · ${it.what} → ${it.setting}" }
        assertEquals("rows with no place in the new settings", emptyList<String>(), lost)

        val moved = BEFORE.filter { it.dropped == null }
            .filter { old -> Setting.valueOf(old.setting!!).page != old.page }
            .map { "${it.where} · ${it.what}: ${Setting.valueOf(it.setting!!).page}, agreed ${it.page}" }
        assertEquals("rows on another page than agreed", emptyList<String>(), moved)

        val dropped = BEFORE.filter { it.dropped != null }
        assertEquals("rows dropped on purpose, each by a named decision", 4, dropped.size)

        val root = MainSourceTree.root()
        val unplaced = Setting.entries.filter { s ->
            screens.getValue(s.page).none { path ->
                "Setting.${s.name})" in File(root, path).takeIf { it.isFile }?.readText().orEmpty()
            }
        }.map { "${it.name} (${it.page})" }
        assertEquals("settings no screen places", emptyList<String>(), unplaced)

        val extra = Setting.entries.filter { s -> BEFORE.none { it.setting == s.name } }.map { it.name }.toSet()
        assertEquals("control: the registry holds the table's rows and the named new ones", INSIDE, extra)
    }
}
