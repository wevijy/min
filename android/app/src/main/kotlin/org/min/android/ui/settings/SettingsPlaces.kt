// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag

/**
 * TASK-674: the settings screens after the redesign — the pages of the
 * agreed design page (`target/design-review/settings-v2`), by number.
 */
enum class SettingsPage {
    /** 0.1/0.2 — the Settings tab. */
    HUB,

    /** 1.1 — profile, ID, logging out, erasing (TASK-720: recovery moved to [BACKUP]). */
    ACCOUNT,

    /** 1.2 — TASK-720: "Phrase and backup", the phrase and password rows and the backup file. */
    BACKUP,

    /** The recovery phrase behind its gate (was a card inside Backup). */
    PHRASE,

    /** The account password screen, opened from Account. */
    PASSWORD,

    /** 3.1 — what the people you talk to see, and the blocked. */
    PRIVACY,

    /** TASK-720: "App lock" on the second level, with what this phone hides and clears. */
    APP_LOCK,

    /** 4.1 — new: notification content and messages in the background. */
    NOTIFICATIONS,

    /** 2.1 — the transports and the help to the network. */
    NETWORK,

    /** TASK-720: "Nodes", one list of internet and mail nodes (decision 4). */
    NODES,

    /** 5.1. */
    DATA,

    /** 5.2 — "More" under Data and storage. */
    DATA_MORE,

    /** 6.1 — was "Interface". */
    APPEARANCE,

    /** 7.1. */
    ABOUT,
}

/**
 * TASK-674 AC#2: every row of the settings, and the page it now lives on.
 * A screen marks each of its rows with [settingTag]; the test
 * `every_setting_has_a_place` checks each row the app had before the
 * redesign against this list and against the screen that must draw it.
 */
enum class Setting(val page: SettingsPage) {
    // 0.1 / 0.2, TASK-720: four groups
    ACCOUNT_ENTRY(SettingsPage.HUB),
    NOTIFICATIONS_OFF_CARD(SettingsPage.HUB),
    PHRASE_CHECK_CARD(SettingsPage.HUB),
    BACKUP_ENTRY(SettingsPage.HUB),
    APP_LOCK(SettingsPage.HUB),
    PRIVACY_ENTRY(SettingsPage.HUB),
    NETWORK_ENTRY(SettingsPage.HUB),
    NODES_ENTRY(SettingsPage.HUB),
    NOTIFICATIONS_ENTRY(SettingsPage.HUB),
    DATA_ENTRY(SettingsPage.HUB),
    APPEARANCE_ENTRY(SettingsPage.HUB),
    LANGUAGE(SettingsPage.HUB),
    ABOUT_ENTRY(SettingsPage.HUB),

    // 1.1
    NAME(SettingsPage.ACCOUNT),
    STATUS(SettingsPage.ACCOUNT),
    PHOTO(SettingsPage.ACCOUNT),
    AVATAR_COLOR(SettingsPage.ACCOUNT),
    OWN_ID(SettingsPage.ACCOUNT),
    LOGOUT(SettingsPage.ACCOUNT),
    DELETE_ALL(SettingsPage.ACCOUNT),

    // the password screen, unchanged inside
    CHANGE_PASSWORD(SettingsPage.PASSWORD),

    // the phrase, as it was inside Backup
    SHOW_PHRASE(SettingsPage.PHRASE),

    // 1.2
    PHRASE_ENTRY(SettingsPage.BACKUP),
    PASSWORD_ENTRY(SettingsPage.BACKUP),
    BACKUP_WITH_FILES(SettingsPage.BACKUP),
    BACKUP_SAVE(SettingsPage.BACKUP),
    BACKUP_SHARE(SettingsPage.BACKUP),
    BACKUP_RESTORE(SettingsPage.BACKUP),
    BACKUP_NOTE(SettingsPage.BACKUP),

    // 2.1
    WIFI(SettingsPage.NETWORK),
    VPN_HINT(SettingsPage.NETWORK),
    BLUETOOTH(SettingsPage.NETWORK),
    RELAY(SettingsPage.NETWORK),
    RELAY_ONLY_CHARGING(SettingsPage.NETWORK),
    RELAY_THRESHOLD(SettingsPage.NETWORK),
    RELAY_METERED(SettingsPage.NETWORK),

    // TASK-720: Nodes
    NODES(SettingsPage.NODES),

    // TASK-720: App lock
    HIDE_SCREEN(SettingsPage.APP_LOCK),
    CLEAR_CLIPBOARD(SettingsPage.APP_LOCK),

    // 3.1
    READ_RECEIPTS(SettingsPage.PRIVACY),
    SHOW_READ(SettingsPage.PRIVACY),
    TYPING(SettingsPage.PRIVACY),
    ASK_NO_SCREENSHOTS(SettingsPage.PRIVACY),
    ASK_NO_FORWARD(SettingsPage.PRIVACY),
    REMOVE_FILE_LOCATION(SettingsPage.PRIVACY),
    BLOCKED(SettingsPage.PRIVACY),

    // 4.1
    NOTIFICATION_CONTENT(SettingsPage.NOTIFICATIONS),
    BATTERY(SettingsPage.NOTIFICATIONS),
    BACKGROUND_DELIVERY(SettingsPage.NOTIFICATIONS),
    BACKGROUND_RESEND(SettingsPage.NOTIFICATIONS),
    AUTOSTART(SettingsPage.NOTIFICATIONS),

    // 5.1
    STORAGE_SUMMARY(SettingsPage.DATA),
    CLEAR_CACHE(SettingsPage.DATA),
    AUTO_DOWNLOAD(SettingsPage.DATA),
    AUTO_DOWNLOAD_UP_TO(SettingsPage.DATA),
    KEEP_FILES(SettingsPage.DATA),
    SENDER_HOLD(SettingsPage.DATA),
    DATA_MORE_ENTRY(SettingsPage.DATA),
    CHATS_USAGE(SettingsPage.DATA),

    // 5.2
    UPLOAD_MODE(SettingsPage.DATA_MORE),
    MAX_SEND(SettingsPage.DATA_MORE),
    MAX_DOWNLOAD(SettingsPage.DATA_MORE),
    SLOW_ETA(SettingsPage.DATA_MORE),

    // 6.1
    THEME(SettingsPage.APPEARANCE),
    ACCENT(SettingsPage.APPEARANCE),
    WALLPAPER(SettingsPage.APPEARANCE),
    TEXT_SIZE(SettingsPage.APPEARANCE),

    // 7.1
    VERSION(SettingsPage.ABOUT),
    COUNTERS(SettingsPage.ABOUT),
    LICENSES(SettingsPage.ABOUT),
    JOURNAL(SettingsPage.ABOUT),
    SHARE_DIAGNOSTICS(SettingsPage.ABOUT),
    CLEAR_JOURNAL(SettingsPage.ABOUT),
}

/** Marks a row as the place of [setting] (a test tag, so a test finds it too). */
fun Modifier.settingTag(setting: Setting): Modifier = testTag("setting:${setting.name}")
