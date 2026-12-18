// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import android.content.res.Resources
import androidx.annotation.StringRes
import androidx.compose.animation.core.Animatable
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.drawscope.ContentDrawScope
import androidx.compose.ui.node.CompositionLocalConsumerModifierNode
import androidx.compose.ui.node.DrawModifierNode
import androidx.compose.ui.node.ModifierNodeElement
import androidx.compose.ui.node.currentValueOf
import androidx.compose.ui.node.invalidateDraw
import androidx.compose.ui.relocation.bringIntoView
import java.text.Collator
import java.util.Locale
import kotlinx.coroutines.launch
import org.min.android.R
import org.min.android.ui.theme.LocalMinColors
import org.min.android.ui.theme.MinMotion

/**
 * TASK-726: what search knows of one [Setting] — its human title and, where
 * people say it in other words, a string of synonyms separated by commas
 * (`values/` and `values-ru/`). Searched by neither: a hit by a synonym is
 * captioned with it.
 */
class SettingSearch(@StringRes val title: Int, @StringRes val synonyms: Int? = null)

/**
 * TASK-726: the search entry of every registry row; null for the five cards
 * that explain rather than set something (decided 2026-12-17: not searched).
 *
 * The `when` has no `else`: a new [Setting] does not compile until it is
 * given a title here (or named a card) — that is how the registry stays
 * searchable as it grows.
 */
fun Setting.search(): SettingSearch? = when (this) {
    Setting.ACCOUNT_ENTRY -> SettingSearch(R.string.id_title, R.string.search_syn_account)
    Setting.NOTIFICATIONS_OFF_CARD, Setting.PHRASE_CHECK_CARD -> null
    Setting.PRIVACY_ENTRY -> SettingSearch(R.string.s_privacy)
    Setting.NOTIFICATIONS_ENTRY -> SettingSearch(R.string.s_notifications)
    Setting.NETWORK_ENTRY -> SettingSearch(R.string.s_net)
    Setting.DATA_ENTRY -> SettingSearch(R.string.s_data, R.string.search_syn_data)
    Setting.APPEARANCE_ENTRY -> SettingSearch(R.string.s_interface, R.string.search_syn_appearance)
    Setting.ABOUT_ENTRY -> SettingSearch(R.string.s_about, R.string.search_syn_about)

    Setting.NAME -> SettingSearch(R.string.account_name)
    Setting.STATUS -> SettingSearch(R.string.profile_status)
    Setting.PHOTO -> SettingSearch(R.string.account_photo, R.string.search_syn_avatar)
    Setting.AVATAR_COLOR -> SettingSearch(R.string.profile_avatar_color, R.string.search_syn_avatar)
    Setting.PHRASE_ENTRY -> SettingSearch(R.string.id_backup_phrase, R.string.search_syn_phrase)
    Setting.PASSWORD_ENTRY -> SettingSearch(R.string.s_recovery)
    Setting.BACKUP_ENTRY -> SettingSearch(R.string.s_backup, R.string.search_syn_backup)
    Setting.LOGOUT -> SettingSearch(R.string.recovery_logout, R.string.search_syn_logout)
    Setting.DELETE_ALL -> SettingSearch(R.string.s_delete_all, R.string.search_syn_delete_all)
    Setting.CHANGE_PASSWORD -> SettingSearch(R.string.recovery_change)
    Setting.SHOW_PHRASE -> SettingSearch(R.string.search_title_show_phrase, R.string.search_syn_phrase)
    Setting.BACKUP_WITH_FILES -> SettingSearch(R.string.backup_with_files, R.string.search_syn_backup_file)
    Setting.BACKUP_SAVE -> SettingSearch(R.string.backup_export, R.string.search_syn_backup_file)
    Setting.BACKUP_SHARE -> SettingSearch(R.string.backup_share, R.string.search_syn_backup_file)
    Setting.BACKUP_RESTORE -> SettingSearch(R.string.backup_import, R.string.search_syn_restore)
    Setting.BACKUP_NOTE -> null

    Setting.WIFI -> SettingSearch(R.string.net_wifi_title, R.string.search_syn_wifi)
    Setting.VPN_HINT -> null
    Setting.BLUETOOTH -> SettingSearch(R.string.net_ble_title, R.string.search_syn_bluetooth)
    Setting.RELAY -> SettingSearch(R.string.net_relay_title, R.string.search_syn_relay)
    Setting.RELAY_THRESHOLD -> SettingSearch(R.string.net_relay_threshold_title, R.string.search_syn_battery)
    Setting.RELAY_METERED -> SettingSearch(R.string.net_relay_metered_title, R.string.search_syn_metered)
    Setting.NODES -> SettingSearch(R.string.nodes_title, R.string.search_syn_nodes)
    Setting.UPLOAD_MODE -> SettingSearch(R.string.data_upload_mode)

    Setting.APP_LOCK -> SettingSearch(R.string.s_applock, R.string.search_syn_app_lock)
    Setting.HIDE_SCREEN -> SettingSearch(R.string.s_scrsec, R.string.search_syn_hide_screen)
    Setting.CLEAR_CLIPBOARD -> SettingSearch(R.string.s_clip_clear, R.string.search_syn_clipboard)
    Setting.READ_RECEIPTS -> SettingSearch(R.string.s_read_receipts, R.string.search_syn_read)
    Setting.SHOW_READ -> SettingSearch(R.string.iface_show_read, R.string.search_syn_ticks)
    Setting.TYPING -> SettingSearch(R.string.s_typing, R.string.search_syn_typing)
    Setting.ASK_NO_SCREENSHOTS -> SettingSearch(R.string.s_ask_noss, R.string.search_syn_screenshot)
    Setting.ASK_NO_FORWARD -> SettingSearch(R.string.s_ask_nofwd, R.string.search_syn_forward)
    Setting.BLOCKED -> SettingSearch(R.string.s_blocked, R.string.search_syn_blocked)

    Setting.NOTIFICATION_CONTENT -> SettingSearch(R.string.notif_content_label, R.string.search_syn_notif_content)
    Setting.BATTERY -> SettingSearch(R.string.net_background_label, R.string.search_syn_background)
    Setting.BACKGROUND_DELIVERY -> SettingSearch(R.string.s_bg_delivery)
    Setting.BACKGROUND_RESEND -> SettingSearch(R.string.s_bg_resend)
    Setting.AUTOSTART -> SettingSearch(R.string.net_autostart_title, R.string.search_syn_autostart)

    Setting.STORAGE_SUMMARY -> null
    Setting.CLEAR_CACHE -> SettingSearch(R.string.search_title_clear_cache, R.string.search_syn_space)
    Setting.AUTO_DOWNLOAD -> SettingSearch(R.string.data_auto_download, R.string.search_syn_download)
    Setting.AUTO_DOWNLOAD_UP_TO -> SettingSearch(R.string.data_auto_download_up_to, R.string.search_syn_auto_download)
    Setting.KEEP_FILES -> SettingSearch(R.string.data_keep_files, R.string.search_syn_keep_files)
    Setting.SENDER_HOLD -> SettingSearch(R.string.data_hold)
    Setting.CHATS_USAGE -> SettingSearch(R.string.data_chat_files, R.string.search_syn_space)
    Setting.DELETE_CHAT_FILES -> SettingSearch(R.string.search_title_delete_chat_files, R.string.search_syn_space)
    Setting.KEPT_FILES -> SettingSearch(R.string.data_kept, R.string.search_syn_kept)
    Setting.MAX_SEND -> SettingSearch(R.string.search_title_max_send, R.string.search_syn_file_size)
    Setting.MAX_DOWNLOAD -> SettingSearch(R.string.search_title_max_download, R.string.search_syn_file_size)
    Setting.SLOW_ETA -> SettingSearch(R.string.data_slow_eta)

    Setting.THEME -> SettingSearch(R.string.iface_dark_theme, R.string.search_syn_theme)
    Setting.ACCENT -> SettingSearch(R.string.iface_accent, R.string.search_syn_accent)
    Setting.WALLPAPER -> SettingSearch(R.string.iface_wallpaper, R.string.search_syn_wallpaper)
    Setting.TEXT_SIZE -> SettingSearch(R.string.iface_text_size, R.string.search_syn_text_size)
    Setting.LANGUAGE -> SettingSearch(R.string.iface_language, R.string.search_syn_language)

    Setting.VERSION -> SettingSearch(R.string.about_version, R.string.search_syn_version)
    Setting.COUNTERS -> SettingSearch(R.string.about_counters)
    Setting.LICENSES -> SettingSearch(R.string.about_license_title)
    Setting.JOURNAL -> SettingSearch(R.string.about_journal_title, R.string.search_syn_logs)
    Setting.SHARE_DIAGNOSTICS -> SettingSearch(R.string.about_share_log, R.string.search_syn_bug_report)
    Setting.CLEAR_JOURNAL -> SettingSearch(R.string.about_clear_log, R.string.search_syn_logs)
    Setting.OWN_ID -> SettingSearch(R.string.about_address_label, R.string.search_syn_address)
}

/** The page a tap on [this] opens: a section row opens its section, any other row its own page. */
fun Setting.opens(): SettingsPage = when (this) {
    Setting.ACCOUNT_ENTRY -> SettingsPage.ACCOUNT
    Setting.PRIVACY_ENTRY -> SettingsPage.PRIVACY
    Setting.NOTIFICATIONS_ENTRY -> SettingsPage.NOTIFICATIONS
    Setting.NETWORK_ENTRY -> SettingsPage.NETWORK
    Setting.DATA_ENTRY -> SettingsPage.DATA
    Setting.APPEARANCE_ENTRY -> SettingsPage.APPEARANCE
    Setting.ABOUT_ENTRY -> SettingsPage.ABOUT
    else -> page
}

/** Whether [this] is a section of the Settings tab (captioned «Section», opened without a lit row). */
val Setting.isSection: Boolean get() = page == SettingsPage.HUB

/** The page's name and the page it sits in, for the «Account › Backup» caption; null for the tab itself. */
private fun SettingsPage.title(): Pair<Int, SettingsPage?>? = when (this) {
    SettingsPage.HUB -> null
    SettingsPage.ACCOUNT -> R.string.id_title to null
    SettingsPage.BACKUP -> R.string.backup_title to SettingsPage.ACCOUNT
    SettingsPage.PHRASE -> R.string.id_backup_phrase to SettingsPage.ACCOUNT
    SettingsPage.PASSWORD -> R.string.recovery_title to SettingsPage.ACCOUNT
    SettingsPage.PRIVACY -> R.string.s_privacy to null
    SettingsPage.NOTIFICATIONS -> R.string.s_notifications to null
    SettingsPage.NETWORK -> R.string.s_net to null
    SettingsPage.DATA -> R.string.s_data to null
    SettingsPage.APPEARANCE -> R.string.s_interface to null
    SettingsPage.ABOUT -> R.string.s_about to null
}

/** «Account › Backup»: where [page] lives, in [res]'s language. */
internal fun crumbOf(page: SettingsPage, res: Resources): String {
    val (title, parent) = page.title() ?: return res.getString(R.string.settings_search_section)
    val own = res.getString(title)
    return if (parent == null) own else crumbOf(parent, res) + CRUMB_SEPARATOR + own
}

private const val CRUMB_SEPARATOR = " › "

/** One searchable row as the person reads it. */
data class SearchEntry(
    val setting: Setting,
    val title: String,
    val crumb: String,
    val synonyms: List<String>,
)

/** Every searchable row, in registry order, in [res]'s language. */
fun searchEntries(res: Resources): List<SearchEntry> = Setting.entries.mapNotNull { setting ->
    val search = setting.search() ?: return@mapNotNull null
    SearchEntry(
        setting = setting,
        title = res.getString(search.title),
        crumb = crumbOf(setting.page, res),
        synonyms = search.synonyms?.let { id -> res.getString(id).split(',').map { it.trim() }.filter { it.isNotEmpty() } }.orEmpty(),
    )
}

/**
 * A row found: [matchStart] is where the query stands in the title (-1 when
 * it was found by [synonym] only), [matchLength] how long it is there.
 */
data class SettingsHit(val entry: SearchEntry, val matchStart: Int, val matchLength: Int, val synonym: String?)

/** What a query found; [retriedAs] is the query read in the other keyboard layout, when that is what found it. */
data class SettingsSearchResult(val hits: List<SettingsHit>, val retriedAs: String?)

/**
 * TASK-726: the rows [query] finds, best first. A title that starts with
 * the query ranks over one where a word does, over one that merely holds it
 * (3 letters and up), over a synonym; a section a little over a row; then
 * alphabetically. Case and «ё» do not matter. When nothing is found and the
 * query reads as typed in the other layout («ntvf»), it is read in that one
 * («тема»).
 */
fun searchSettings(query: String, entries: List<SearchEntry>, locale: Locale = Locale.getDefault()): SettingsSearchResult {
    val q = normalize(query.trim())
    if (q.isEmpty()) return SettingsSearchResult(emptyList(), null)
    val order = Collator.getInstance(locale)
    val hits = rank(q, entries, order)
    if (hits.isNotEmpty()) return SettingsSearchResult(hits, null)
    val other = otherLayout(q) ?: return SettingsSearchResult(emptyList(), null)
    val retried = rank(other, entries, order)
    return if (retried.isEmpty()) SettingsSearchResult(emptyList(), null) else SettingsSearchResult(retried, other)
}

private fun rank(q: String, entries: List<SearchEntry>, order: Collator): List<SettingsHit> =
    entries.mapNotNull { e -> score(q, e)?.let { (score, hit) -> Triple(score + if (e.setting.isSection) SECTION_BONUS else 0, e.title, hit) } }
        .sortedWith(compareByDescending<Triple<Int, String, SettingsHit>> { it.first }.thenComparator { a, b -> order.compare(a.second, b.second) })
        .map { it.third }

private fun score(q: String, e: SearchEntry): Pair<Int, SettingsHit>? {
    val title = normalize(e.title)
    if (title.startsWith(q)) return TITLE_START to SettingsHit(e, 0, q.length, null)
    val word = wordStart(title, q)
    if (word >= 0) return WORD_START to SettingsHit(e, word, q.length, null)
    if (q.length >= CONTAINS_MIN) {
        val at = title.indexOf(q)
        if (at >= 0) return CONTAINS to SettingsHit(e, at, q.length, null)
    }
    val synonym = e.synonyms.firstOrNull { s -> normalize(s).let { it.startsWith(q) || wordStart(it, q) >= 0 } }
    return synonym?.let { SYNONYM to SettingsHit(e, -1, 0, it) }
}

/** Where a word of [text] starts with [q], or -1. */
private fun wordStart(text: String, q: String): Int {
    var from = 0
    while (true) {
        val at = text.indexOf(q, from)
        if (at < 0) return -1
        if (at == 0 || text[at - 1] in WORD_BREAKS) return at
        from = at + 1
    }
}

internal fun normalize(s: String): String = s.lowercase(Locale.ROOT).replace('ё', 'е')

/** [q] in the other layout of a Russian/English keyboard, or null when it is not all one layout's keys. */
internal fun otherLayout(q: String): String? {
    val map = when {
        q.any { it in EN_TO_RU } -> EN_TO_RU
        q.any { it in RU_TO_EN } -> RU_TO_EN
        else -> return null
    }
    return q.map { map[it] ?: it }.joinToString("")
}

private const val EN_KEYS = "qwertyuiop[]asdfghjkl;'zxcvbnm,."
private const val RU_KEYS = "йцукенгшщзхъфывапролджэячсмитьбю"
private val EN_TO_RU: Map<Char, Char> = EN_KEYS.zip(RU_KEYS).toMap()
private val RU_TO_EN: Map<Char, Char> = RU_KEYS.zip(EN_KEYS).toMap()

private const val WORD_BREAKS = " «»\"(),.·›-"
private const val TITLE_START = 100
private const val WORD_START = 80
private const val CONTAINS = 60
private const val SYNONYM = 40
private const val SECTION_BONUS = 5
private const val CONTAINS_MIN = 3

/**
 * TASK-726: the row a search hit opens, lit once on arrival. The search
 * screen aims it before it navigates; the row's [settingTag] takes the aim
 * when it is laid out, scrolls itself into view and flashes like a message
 * reached from chat search ([MinMotion.highlightFade]). One aim at a time;
 * a row that never appears (a group hidden for now) leaves it to be dropped
 * by the next search.
 */
object SettingJump {
    @Volatile
    private var aimed: Setting? = null

    fun aim(setting: Setting?) {
        aimed = setting
    }

    /** The row waiting to be lit, for tests. */
    internal val pending: Setting? get() = aimed

    internal fun take(setting: Setting): Boolean {
        if (aimed != setting) return false
        aimed = null
        return true
    }
}

/** The flash of [setting]'s row when [SettingJump] aims at it; nothing otherwise. */
internal fun Modifier.settingFlash(setting: Setting): Modifier = this then SettingFlashElement(setting)

private data class SettingFlashElement(val setting: Setting) : ModifierNodeElement<SettingFlashNode>() {
    override fun create() = SettingFlashNode(setting)

    override fun update(node: SettingFlashNode) {
        node.setting = setting
    }
}

private class SettingFlashNode(var setting: Setting) :
    Modifier.Node(), DrawModifierNode, CompositionLocalConsumerModifierNode {
    private val level = Animatable(0f)

    override fun onAttach() {
        if (!SettingJump.take(setting)) return
        coroutineScope.launch {
            withFrameNanos { } // laid out before it asks to be shown
            launch { bringIntoView() }
            level.animateTo(1f, MinMotion.enterSpec()) { invalidateDraw() }
            level.animateTo(0f, MinMotion.highlightFade()) { invalidateDraw() }
        }
    }

    override fun ContentDrawScope.draw() {
        drawContent()
        val lit = level.value
        if (lit > 0f) drawRect(currentValueOf(LocalMinColors).accent.copy(alpha = FLASH_ALPHA * lit))
    }
}

/** As strong as the message lit by chat search (`ChatSearchJump.kt`). */
private const val FLASH_ALPHA = 0.22f
