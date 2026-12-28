// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * `CHAT-DRAFT-AND-SEARCH-IN-SAVED-INSTANCE-STATE` — user text does not
 * live in saveable state.
 *
 * `rememberSaveable` puts the value into the activity's `Bundle`, i.e. hands it
 * across the process boundary: the system holds the `Bundle`, and it survives
 * the app-lock screen as well. An unsent draft and search queries over message
 * bodies went there in the clear, bypassing both sealing layers
 * (SEC-1c `SealingContactPrefs`, SEC-1 `IdentityDek`). This is a storage boundary,
 * not an exploit: there is no bypass of the lock here — the gate is composed before the screen, and
 * writing the `Bundle` to disk remains `UNCONFIRMED`, because `persistableMode`
 * is not set and `PersistableBundle` is not used. The fix does not
 * depend on this answer.
 *
 * The rule is enumerating: ALL saveable state of the tree is parsed, and each
 * name must be in the list below with a reason. A new variable is a decision
 * "content or flag", and it has to be made here, not silently.
 *
 * The instrument is the source text ([MainSourceTree]): `rememberSaveable` is a
 * `@Composable`, and it cannot be executed in plain JVM.
 */
class PlaintextUiStatePolicyTest {

    /**
     * What has the right to go into `Bundle`, and why. The values are flags, indices
     * and already-public material; conversation content is not among them.
     */
    private val allowed = mapOf(
        "ui/onboarding/OnboardingScreen.kt::step" to "wizard step index",
        "ui/onboarding/OnboardingScreen.kt::name" to "profile name — the same one the announce carries",
        "ui/onboarding/OnboardingScreen.kt::tried" to "flag \"Get started was pressed\" (TASK-558), not the name",
        "ui/onboarding/OnboardingScreen.kt::restored" to "flag \"the account came from a backup\" (TASK-690), not its content",
        "ui/onboarding/OnboardingScreen.kt::advanced" to "flag \"creation moved the steps on once\" (TASK-690)",
        "ui/chats/ChatListScreen.kt::showNewChat" to "flag \"new-chat dialog open\", not its fields",
        "ui/chats/NewChatDialog.kt::scanning" to "flag \"scan sheet open\" (TASK-874), not the code",
        "ui/rosters/RostersScreen.kt::scanning" to "flag \"scan sheet open\" (TASK-874), not the code",
        "ui/settings/NodesGroup.kt::scanning" to "flag \"scan sheet open\" (TASK-874), not the code",
        "ui/chats/ChatListScreen.kt::searchOpen" to "flag \"search expanded\", not the query",
        "ui/chats/ChatListScreen.kt::folderIdx" to "filter tab index",
        "ui/chat/ChatScreen.kt::searchOpen" to "flag \"search expanded\", not the query",
        "ui/chat/ImageViewerDialog.kt::chrome" to "flag \"viewer panels shown\", not the picture",
        "ui/chat/NoPairNote.kt::exchanging" to "flag \"exchange sheet open\" (TASK-909), not the card",
        "ui/chat/PhotoSendPreview.kt::sendMenu" to "flag \"long-press menu open\" (TASK-691)",
        "ui/identity/IdentityScreen.kt::showEditName" to "dialog flag",
        "ui/identity/IdentityScreen.kt::draft" to "profile name edit — public material",
        "ui/identity/IdentityScreen.kt::tried" to "flag \"Save was pressed\" (TASK-558), not the name",
        "ui/identity/IdentityScreen.kt::showStatus" to "dialog flag (TASK-674), the status itself is in `remember`",
        "ui/identity/IdentityScreen.kt::showPhoto" to "dialog flag (TASK-674)",
        "ui/identity/IdentityScreen.kt::viewingOwn" to "flag \"own photo open full screen\" (TASK-830), the photo is in `remember`",
        "ui/components/SettingsKit.kt::showInfo" to "flag \"info card open\" (TASK-674), the card text is a resource",
        "ui/components/SettingsKit.kt::open" to "flag \"choice sheet open\" (TASK-674), the choice is an index",
        "ui/settings/RelayConditionsRows.kt::editing" to "dialog flag (TASK-674), the typed number is in `remember`",
        "ui/settings/WifiVpnHint.kt::open" to "flag \"VPN card open\" (TASK-674)",
        "ui/verify/VerifyScreen.kt::verified" to "verification result flag",
        "ui/verify/VerifyScreen.kt::scanning" to "flag \"scan sheet open\" (TASK-633), not the card",
        "ui/verify/VerifyScreen.kt::photoOpen" to "flag \"contact photo open full screen\" (TASK-830), the photo is node state",
        "ui/backup/BackupPhraseCard.kt::showGate" to "dialog flag",
        "ui/backup/BackupPhraseCard.kt::showDenied" to "dialog flag",
        "navigation/MinNavGraph.kt::tab" to "selected tab name",
        "ui/channels/ChannelDiscoveryScreen.kt::showStrangers" to "toggle \"show strangers' channels\"",
        "ui/channels/ChannelDiscoveryScreen.kt::creating" to "flag \"the create form is open\" (TASK-556), not its fields",
        "ui/licenses/LicensesScreen.kt::openIndex" to "index of the open entry in the public license list",
    )

    /** Sites for which the line was introduced: content typed by a person. */
    private val mustStayOffTheBundle = listOf(
        "ui/chat/ChatScreen.kt" to "draft",
        "ui/chat/ChatScreen.kt" to "searchQuery",
        "ui/chats/ChatListScreen.kt" to "searchQuery",
    )

    private val declaration = Regex("""\b(?:var|val)\s+(\w+)\s+by\s+rememberSaveable\b""")

    private fun saveableNames(): Pair<Set<String>, Int> {
        val found = mutableSetOf<String>()
        var occurrences = 0
        var imports = 0
        for (file in MainSourceTree.files()) {
            val mask = MainSourceTree.masked(file.readText())
            occurrences += MainSourceTree.countOf(mask, "rememberSaveable")
            imports += mask.lineSequence().count {
                it.trimStart().startsWith("import") && it.contains("rememberSaveable")
            }
            for (m in declaration.findAll(mask)) {
                found += "${MainSourceTree.relative(file)}::${m.groupValues[1]}"
            }
        }
        return found to (occurrences - imports)
    }

    @Test
    fun every_saveable_state_in_the_tree_is_a_flag_an_index_or_public_material() {
        val (found, nonImportOccurrences) = saveableNames()

        // Power against an independent count. The parsed declarations must be
        // exactly as many as the mentions of `rememberSaveable` minus the
        // imports; an undercount is read as "the template does not know the shape" (for example,
        // a form `val x = rememberSaveable { … }` without `by` appeared), not as
        // "there is less saveable state".
        assertEquals(
            "declarations parsed vs. mentions outside imports: the pattern does not know this shape",
            nonImportOccurrences,
            found.size,
        )
        assertTrue("saveable state is not visible at all: the probe looks in the wrong place", found.isNotEmpty())

        val unlisted = (found - allowed.keys).sorted()
        assertEquals(
            "new saveable state (examined: ${found.size}). Is it content or " +
                "a flag? Content goes in `remember`; for a flag, add it here with a reason: $unlisted",
            emptyList<String>(),
            unlisted,
        )
        val stale = (allowed.keys - found).sorted()
        assertEquals("allowlist has diverged from the tree: $stale", emptyList<String>(), stale)
    }

    @Test
    fun the_draft_and_both_search_queries_are_plain_remember() {
        // The absence of a name in the saveable set by itself would mean
        // "the variable no longer exists". So it is checked positively: it is there
        // and declared via `remember`.
        var checked = 0
        val offenders = mutableListOf<String>()
        for ((relative, name) in mustStayOffTheBundle) {
            val mask = MainSourceTree.masked(MainSourceTree.file(relative).readText())
            checked++
            val plain = Regex("""\bvar\s+$name\s+by\s+remember\s*[({]""").containsMatchIn(mask)
            // TASK-553: or a draft held by the store (`rememberDraft`, SQLCipher
            // with a sealed cell), which is off the Bundle as well.
            val stored = Regex("""\bvar\s+$name\s+by\s+(\w+)::text\b""").find(mask)?.groupValues?.get(1)
                ?.let { holder -> Regex("""\bval\s+$holder\s*=\s*rememberDraft\s*[(<]""").containsMatchIn(mask) } == true
            if (!plain && !stored) offenders += "$relative::$name"
        }
        assertEquals("sites examined", mustStayOffTheBundle.size, checked)
        assertEquals(
            "user text must live in `remember`, not go to the Bundle: $offenders",
            emptyList<String>(),
            offenders,
        )
    }
}
