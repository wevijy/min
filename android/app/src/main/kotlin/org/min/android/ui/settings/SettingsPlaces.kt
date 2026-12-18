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

    /** 1.1 — profile, ID, recovery (merged with "Recovery & backup"), logging out, erasing. */
    ACCOUNT,

    /** 1.2 — the backup file. */
    BACKUP,

    /** The recovery phrase behind its gate (was a card inside Backup). */
    PHRASE,

    /** The account password screen, opened from Account. */
    PASSWORD,

    /** 3.1 — what this phone does (the lock among it), what the people you talk to see, the blocked. */
    PRIVACY,

    /** 4.1 — new: notification content and messages in the background. */
    NOTIFICATIONS,

    /** 2.1 — the transports, the help to the network, the one list of nodes (TASK-720, TASK-764). */
    NETWORK,

    /** 5.1; TASK-813: with what "More" (5.2) held but the mail node. */
    DATA,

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
    // 0.1 / 0.2, TASK-764: one card of five sections again
    ACCOUNT_ENTRY(SettingsPage.HUB),
    NOTIFICATIONS_OFF_CARD(SettingsPage.HUB),
    PHRASE_CHECK_CARD(SettingsPage.HUB),
    PRIVACY_ENTRY(SettingsPage.HUB),
    NOTIFICATIONS_ENTRY(SettingsPage.HUB),
    NETWORK_ENTRY(SettingsPage.HUB),
    DATA_ENTRY(SettingsPage.HUB),
    APPEARANCE_ENTRY(SettingsPage.HUB),
    ABOUT_ENTRY(SettingsPage.HUB),

    // 1.1
    NAME(SettingsPage.ACCOUNT),
    STATUS(SettingsPage.ACCOUNT),
    PHOTO(SettingsPage.ACCOUNT),
    AVATAR_COLOR(SettingsPage.ACCOUNT),
    PHRASE_ENTRY(SettingsPage.ACCOUNT),
    PASSWORD_ENTRY(SettingsPage.ACCOUNT),
    BACKUP_ENTRY(SettingsPage.ACCOUNT),
    LOGOUT(SettingsPage.ACCOUNT),
    DELETE_ALL(SettingsPage.ACCOUNT),

    // the password screen, unchanged inside
    CHANGE_PASSWORD(SettingsPage.PASSWORD),

    // the phrase, as it was inside Backup
    SHOW_PHRASE(SettingsPage.PHRASE),

    // 1.2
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
    RELAY_THRESHOLD(SettingsPage.NETWORK),
    RELAY_METERED(SettingsPage.NETWORK),

    // TASK-720: one list of internet and mail nodes; TASK-764: inside Network
    NODES(SettingsPage.NETWORK),

    // TASK-813: from 5.2, under the nodes
    UPLOAD_MODE(SettingsPage.NETWORK),

    // 3.1
    APP_LOCK(SettingsPage.PRIVACY),
    HIDE_SCREEN(SettingsPage.PRIVACY),
    CLEAR_CLIPBOARD(SettingsPage.PRIVACY),
    READ_RECEIPTS(SettingsPage.PRIVACY),
    SHOW_READ(SettingsPage.PRIVACY),
    TYPING(SettingsPage.PRIVACY),
    ASK_NO_SCREENSHOTS(SettingsPage.PRIVACY),
    ASK_NO_FORWARD(SettingsPage.PRIVACY),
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
    CHATS_USAGE(SettingsPage.DATA),

    // TASK-813: the files of chats are deleted on their own, and what is not deleted here
    DELETE_CHAT_FILES(SettingsPage.DATA),
    KEPT_FILES(SettingsPage.DATA),

    // TASK-813: from 5.2
    MAX_SEND(SettingsPage.DATA),
    MAX_DOWNLOAD(SettingsPage.DATA),
    SLOW_ETA(SettingsPage.DATA),

    // 6.1
    THEME(SettingsPage.APPEARANCE),
    ACCENT(SettingsPage.APPEARANCE),
    WALLPAPER(SettingsPage.APPEARANCE),
    TEXT_SIZE(SettingsPage.APPEARANCE),
    LANGUAGE(SettingsPage.APPEARANCE),

    // 7.1
    VERSION(SettingsPage.ABOUT),
    COUNTERS(SettingsPage.ABOUT),
    LICENSES(SettingsPage.ABOUT),
    JOURNAL(SettingsPage.ABOUT),
    SHARE_DIAGNOSTICS(SettingsPage.ABOUT),
    CLEAR_JOURNAL(SettingsPage.ABOUT),

    // TASK-809: the permanent address, behind a reveal (was on Account).
    OWN_ID(SettingsPage.ABOUT),
}

/**
 * Marks a row as the place of [setting] (a test tag, so a test finds it too).
 * TASK-726: the row a settings search opens lights up here ([SettingJump]).
 */
fun Modifier.settingTag(setting: Setting): Modifier = testTag("setting:${setting.name}").settingFlash(setting)
