// SPDX-License-Identifier: Apache-2.0
package org.min.android.navigation

import android.net.Uri
import androidx.activity.BackEventCompat
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.LocalActivity
import androidx.compose.animation.SharedTransitionLayout
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavHostController
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import org.min.android.service.NodeViewModel
import org.min.android.ui.channels.ChannelDiscoveryScreen
import org.min.android.ui.channels.ChannelScreen
import org.min.android.ui.chat.ChatScreen
import org.min.android.ui.chats.ChatListScreen
import org.min.android.ui.components.ErrorNoticeHost
import org.min.android.ui.components.InlineErrors
import org.min.android.ui.components.LocalInlineErrors
import org.min.android.ui.components.LocalNavAnimatedScope
import org.min.android.ui.components.LocalSharedTransitionScope
import org.min.android.ui.components.MinTab
import org.min.android.ui.components.NowPlayingBar
import org.min.android.ui.desync.DesyncDialog
import org.min.android.ui.groups.GroupChatScreen
import org.min.android.ui.groups.GroupsScreen
import org.min.android.ui.identity.IdentityScreen
import org.min.android.ui.licenses.LicensesScreen
import org.min.android.ui.nearby.NearbyScreen
import org.min.android.ui.onboarding.OnboardingScreen
import org.min.android.ui.about.AboutScreen
import org.min.android.ui.applock.AppLockSettingsScreen
import org.min.android.ui.backup.BackupSettingsScreen
import org.min.android.ui.backup.RecoveryPhraseScreen
import org.min.android.ui.blocked.BlockedContactsScreen
import org.min.android.ui.privacy.PrivacySettingsScreen
import org.min.android.ui.recovery.RecoverySettingsScreen
import org.min.android.ui.rosters.RosterInviteDialog
import org.min.android.ui.rosters.RosterViewScreen
import org.min.android.ui.rosters.RostersScreen
import org.min.android.ui.settings.DataStorageSettingsScreen
import org.min.android.ui.settings.InterfaceSettingsScreen
import org.min.android.ui.settings.WallpaperSettingsScreen
import org.min.android.ui.components.rememberKeptInput
import org.min.android.ui.settings.NetSettingsScreen
import org.min.android.ui.settings.NodeScreen
import org.min.android.ui.settings.NodeSetupScreen
import org.min.android.ui.settings.SettingsScreen
import org.min.android.ui.settings.SettingsSearchScreen
import androidx.compose.runtime.collectAsState
import org.min.android.ui.settings.NotificationsSettingsScreen
import org.min.android.ui.theme.MinMotion
import org.min.android.ui.verify.VerifyScreen

object Routes {
    const val ONBOARDING = "onboarding"
    const val MAIN = "main"
    const val IDENTITY = "identity"
    const val NET = "net"
    const val NODE = "node" // TASK-878: one saved node; which one is not in the route
    const val NODE_SETUP = "node_setup" // TASK-877: a node on the person's own server
    const val APPLOCK = "applock"
    const val PRIVACY = "privacy" // U6 FT-9: hub (applock + blocked + scrsec)
    const val INTERFACE = "interface" // UI-REDESIGN M4: appearance (design-first shell)
    const val WALLPAPER = "wallpaper" // TASK-815: the chat wallpaper's colour and pattern
    const val DATA = "data_storage" // TASK-334: file limits; TASK-338 adds storage
    const val RECOVERY = "recovery" // IDEXPORT #1: set/change pass + logout
    const val BACKUP = "backup" // IDEXPORT #3: encrypted backup export/import
    const val PHRASE = "phrase" // TASK-674: the recovery phrase on its own screen
    const val NOTIFICATIONS = "notifications" // TASK-674: what notifications show, background work
    const val ABOUT = "about" // U6 FT-8: version/licence
    const val LICENSES = "licenses" // licence texts of the bundled components
    const val SETTINGS_SEARCH = "settings_search" // TASK-726: search in Settings
    const val ROSTERS = "rosters" // MSGR-CHANNEL/GROUP UI-1: channels/groups
    const val ROSTER_VIEW = "roster_view" // UI-3: roster_view/{id}/{name}
    const val BLOCKED = "blocked" // MSGR-BLOCK-unblock-ui: the list of blocked contacts
    const val CHAT = "chat" // chat/{hash}/{name}
    const val VERIFY = "verify" // verify/{hash}/{name}
    const val GROUPS = "groups" // GROUP-FS F11: MLS groups (separate from ROSTERS)
    const val GROUP_CHAT = "group_chat" // F11-S5: group_chat/{gid}/{name}
    const val CHANNEL_DISCOVERY = "channel_discovery" // CHANNEL-S4: channel search

    /** TASK-563: query flag that opens [RECOVERY] with the logout confirmation up. */
    const val RECOVERY_LOGOUT_ARG = "logout"

    /** TASK-556: query flag that opens [CHANNEL_DISCOVERY] with the create form up. */
    const val CHANNEL_CREATE_ARG = "create"
    const val CHANNEL = "channel" // channel/{channel hex}
}

/**
 * TASK-399 (decision 2026-10-20): Back on the root of a tab other than
 * "Chats" goes to "Chats"; on the root of "Chats" the system takes it (Min
 * goes to the background). Inside a tab the nav graph pops as before: this
 * handler lives in the tabs' destination, so it is gone while another screen
 * is on top, and a tab's own handler registers after it and wins.
 */
@Composable
internal fun TabRootBackHandler(tab: String, onTab: (String) -> Unit) {
    BackHandler(enabled = tab != MinTab.Chats.route) { onTab(MinTab.Chats.route) }
}

/**
 * Single-activity nav. 4e: onboarding → main (tabs) → identity / net /
 * chat/{hash}/{name}. NodeViewModel is activity-scoped (a shared event hub:
 * peers/nearby/chats/messages). The name in the route is Uri.encode/decode.
 */
@Composable
fun MinNavGraph(
    isOnboarded: Boolean,
    onOnboarded: () -> Unit = {},
    deepLinkChat: Pair<String, String>? = null,
    onDeepLinkConsumed: () -> Unit = {},
    deepLinkGroup: Pair<String, String>? = null,
    onDeepLinkGroupConsumed: () -> Unit = {},
    deepLinkIntro: String? = null,
    onDeepLinkIntroConsumed: () -> Unit = {},
    deepLinkNode: String? = null,
    onDeepLinkNodeConsumed: () -> Unit = {},
    navController: NavHostController = rememberNavController(),
) {
    // MSGR-NOTIFY N2: deep link from a single-sender notification → straight into the chat.
    // It is composed (and the effect starts) only after the AppLock gate —
    // the lock naturally postpones the navigation. isOnboarded guard: before
    // onboarding there are no chats (but a stale extra is possible) → just consume.
    LaunchedEffect(deepLinkChat) {
        val (hash, name) = deepLinkChat ?: return@LaunchedEffect
        if (isOnboarded) {
            navController.navigate("${Routes.CHAT}/$hash/${Uri.encode(name)}") {
                launchSingleTop = true
            }
        }
        onDeepLinkConsumed()
    }
    // TASK-565: the same for a group's notification.
    LaunchedEffect(deepLinkGroup) {
        val (gid, name) = deepLinkGroup ?: return@LaunchedEffect
        if (isOnboarded) {
            navController.navigate("${Routes.GROUP_CHAT}/$gid/${Uri.encode(name)}") {
                launchSingleTop = true
            }
        }
        onDeepLinkGroupConsumed()
    }
    // ONBOARD-1: deep link from `min://intro`. TASK-414: it lands where a pasted
    // link does — the card sheet on Nearby, "Scan", asking "Add …?" — so the
    // graph pops back to the tabs and hands the link over once. Consume here
    // is against a repeated NAVIGATION, mirroring deepLinkChat above; the link
    // is held in plain `remember` (not the Bundle) until Nearby takes it.
    var introLink by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(deepLinkIntro) {
        val raw = deepLinkIntro ?: return@LaunchedEffect
        if (isOnboarded) {
            introLink = raw
            navController.popBackStack(Routes.MAIN, inclusive = false)
        }
        onDeepLinkIntroConsumed()
    }
    // TASK-718: deep link from `min://node` → Network, on the "Add node?"
    // dialog (TASK-764: the one node list is a group of Network again).
    // Consumed as `deepLinkIntro` above; the link waits in plain `remember`
    // until the Network screen takes it.
    var nodeLink by remember { mutableStateOf<String?>(null) }
    // TASK-878: the node whose page is open. Its link stays out of the route,
    // which is saved in the clear with the back stack.
    val openNode = rememberKeptInput("open-node")
    LaunchedEffect(deepLinkNode) {
        val raw = deepLinkNode ?: return@LaunchedEffect
        if (isOnboarded) {
            nodeLink = raw
            navController.navigate(Routes.NET) { launchSingleTop = true }
        }
        onDeepLinkNodeConsumed()
    }
    // A-S1-S4b: an activity-scoped VM at the graph level — needed for the global
    // desync prompt over any screen (the NavHost below hosts it).
    // TASK-721: the account exists from onboarding's name step on, so
    // `isOnboarded` turns true mid-onboarding. A new start destination
    // rebuilds the graph and resets the back stack to "Chats", past
    // onboarding's own end (the service start, the phrase). The start is the
    // one the controller's graph already has: it outlives a gate too.
    val startDestination = remember(navController) {
        navController.startRouteOrNull() ?: if (isOnboarded) Routes.MAIN else Routes.ONBOARDING
    }
    val rootActivity = LocalActivity.current as ComponentActivity
    val rootNodeVm: NodeViewModel = viewModel(viewModelStoreOwner = rootActivity)
    val rootUi by rootNodeVm.state.collectAsStateWithLifecycle()
    // TASK-516: the screens below declare the errors they show inline; the
    // notice host at the bottom of this Box shows every other one.
    CompositionLocalProvider(LocalInlineErrors provides remember { InlineErrors() }) {
    Box {
    Column {
    // TASK-415: the "now playing" strip over every screen; its title leads to the voice's chat.
    NowPlayingBar(
        onOpenChat = { chat ->
            val here = navController.currentBackStackEntry
            val inChat = here?.destination?.route == "${Routes.CHAT}/{hash}/{name}" &&
                here.arguments?.getString("hash") == chat.hash
            if (!inChat) navController.navigate("${Routes.CHAT}/${chat.hash}/${Uri.encode(chat.name)}")
        },
    )
    // TASK-658: the chat header's avatar flies into the contact's profile.
    SharedTransitionLayout(Modifier.weight(1f)) {
    CompositionLocalProvider(LocalSharedTransitionScope provides this) {
    NavHost(
        navController = navController,
        startDestination = startDestination,
        modifier = Modifier.fillMaxSize(),
        // TASK-605: the library default is a 700 ms fade.
        enterTransition = { MinMotion.screenEnter() },
        exitTransition = { MinMotion.screenExit() },
        // TASK-656: going back, the leaving screen slides off over the one
        // under it, which stays still; the predictive back gesture drives it.
        popEnterTransition = { MinMotion.screenPopEnter() },
        popExitTransition = { MinMotion.screenPopExit() },
        // The library's own predictive transitions shrink the screen in place.
        predictivePopEnterTransition = { MinMotion.screenPopEnter() },
        predictivePopExitTransition = { edge -> MinMotion.screenPopExit(towardLeft = edge == BackEventCompat.EDGE_RIGHT) },
    ) {
        composable(Routes.ONBOARDING) {
            OnboardingScreen(
                onComplete = {
                    onOnboarded()
                    navController.navigate(Routes.MAIN) {
                        popUpTo(Routes.ONBOARDING) { inclusive = true }
                    }
                },
            )
        }
        composable(Routes.MAIN) {
            val activity = LocalActivity.current as ComponentActivity
            val nodeVm: NodeViewModel = viewModel(viewModelStoreOwner = activity)
            var tab by rememberSaveable { mutableStateOf(MinTab.Chats.route) }
            TabRootBackHandler(tab = tab, onTab = { tab = it })
            LaunchedEffect(introLink) {
                if (introLink != null) tab = MinTab.Nearby.route
            }
            val openChat: (String, String) -> Unit = { hash, name ->
                navController.navigate("${Routes.CHAT}/$hash/${Uri.encode(name)}")
            }
            val openGroup: (String, String) -> Unit = { gid, name ->
                navController.navigate("${Routes.GROUP_CHAT}/$gid/${Uri.encode(name)}")
            }
            val openChannel: (String, String) -> Unit = { rid, name ->
                navController.navigate("${Routes.ROSTER_VIEW}/$rid/${Uri.encode(name)}")
            }
            // TASK-656: the tabs sit side by side in a pager, a swipe moves between them.
            MainTabs(tab = tab, onTab = { tab = it }) { page, barHeight ->
                when (page) {
                    MinTab.Chats -> ChatListScreen(
                        nodeVm = nodeVm,
                        onOpenChat = openChat,
                        onOpenGroup = openGroup,
                        onOpenChannel = openChannel,
                        onNewChannel = { navController.navigate("${Routes.CHANNEL_DISCOVERY}?${Routes.CHANNEL_CREATE_ARG}=true") },
                        onOpenGroups = { navController.navigate(Routes.GROUPS) },
                        barHeight = barHeight,
                    )
                    MinTab.Nearby -> NearbyScreen(
                        nodeVm = nodeVm,
                        onOpenChat = openChat,
                        onOpenNet = { navController.navigate(Routes.NET) },
                        introLink = introLink,
                        onIntroLinkTaken = { introLink = null },
                        barHeight = barHeight,
                    )
                    MinTab.Settings -> SettingsScreen(
                        onOpenIdentity = { navController.navigate(Routes.IDENTITY) },
                        onOpenNet = { navController.navigate(Routes.NET) },
                        onOpenPrivacy = { navController.navigate(Routes.PRIVACY) },
                        onOpenInterface = { navController.navigate(Routes.INTERFACE) },
                        onOpenData = { navController.navigate(Routes.DATA) },
                        onCheckPhrase = { navController.navigate(Routes.PHRASE) },
                        onOpenBackup = { navController.navigate(Routes.BACKUP) },
                        onOpenNotifications = { navController.navigate(Routes.NOTIFICATIONS) },
                        onOpenAbout = { navController.navigate(Routes.ABOUT) },
                        onOpenSearch = { navController.navigate(Routes.SETTINGS_SEARCH) },
                        barHeight = barHeight,
                    )
                }
            }
        }
        composable(Routes.IDENTITY) {
            IdentityScreen(
                onBack = { navController.popBackStack() },
                onOpenPhrase = { navController.navigate(Routes.PHRASE) },
                onOpenPassword = { navController.navigate(Routes.RECOVERY) },
                onOpenBackup = { navController.navigate(Routes.BACKUP) },
                onLogout = { navController.navigate("${Routes.RECOVERY}?${Routes.RECOVERY_LOGOUT_ARG}=true") },
            )
        }
        composable(Routes.APPLOCK) {
            AppLockSettingsScreen(onBack = { navController.popBackStack() })
        }
        composable(Routes.PRIVACY) {
            val activity = LocalActivity.current as ComponentActivity
            val nodeVm: NodeViewModel = viewModel(viewModelStoreOwner = activity)
            val node by nodeVm.state.collectAsState()
            PrivacySettingsScreen(
                onBack = { navController.popBackStack() },
                onOpenAppLock = { navController.navigate(Routes.APPLOCK) },
                onOpenBlocked = { navController.navigate(Routes.BLOCKED) },
                blockedCount = node.blocked.size,
            )
        }
        composable(Routes.NOTIFICATIONS) {
            NotificationsSettingsScreen(onBack = { navController.popBackStack() })
        }
        composable(Routes.PHRASE) {
            RecoveryPhraseScreen(onBack = { navController.popBackStack() })
        }
        composable(Routes.INTERFACE) {
            InterfaceSettingsScreen(
                onBack = { navController.popBackStack() },
                onOpenWallpaper = { navController.navigate(Routes.WALLPAPER) },
            )
        }
        composable(Routes.WALLPAPER) {
            WallpaperSettingsScreen(onBack = { navController.popBackStack() })
        }
        composable(Routes.DATA) {
            val activity = LocalActivity.current as ComponentActivity
            val nodeVm: NodeViewModel = viewModel(viewModelStoreOwner = activity)
            DataStorageSettingsScreen(
                nodeVm = nodeVm,
                onBack = { navController.popBackStack() },
            )
        }
        composable(
            "${Routes.RECOVERY}?${Routes.RECOVERY_LOGOUT_ARG}={${Routes.RECOVERY_LOGOUT_ARG}}",
            arguments = listOf(
                navArgument(Routes.RECOVERY_LOGOUT_ARG) {
                    type = NavType.BoolType
                    defaultValue = false
                },
            ),
        ) { entry ->
            RecoverySettingsScreen(
                onBack = { navController.popBackStack() },
                startLogout = entry.arguments?.getBoolean(Routes.RECOVERY_LOGOUT_ARG) == true,
            )
        }
        composable(Routes.BACKUP) {
            BackupSettingsScreen(onBack = { navController.popBackStack() })
        }
        composable(Routes.ABOUT) {
            AboutScreen(
                onBack = { navController.popBackStack() },
                onOpenLicenses = { navController.navigate(Routes.LICENSES) },
            )
        }
        composable(Routes.LICENSES) {
            LicensesScreen(onBack = { navController.popBackStack() })
        }
        composable(Routes.SETTINGS_SEARCH) {
            SettingsSearchScreen(
                onBack = { navController.popBackStack() },
                onOpen = { setting -> openFromSearch(navController, setting) },
            )
        }
        composable(Routes.BLOCKED) {
            BlockedContactsScreen(onBack = { navController.popBackStack() })
        }
        composable(Routes.ROSTERS) {
            val activity = LocalActivity.current as ComponentActivity
            val nodeVm: NodeViewModel = viewModel(viewModelStoreOwner = activity)
            RostersScreen(
                nodeVm = nodeVm,
                onBack = { navController.popBackStack() },
                onOpenRoster = { id, name ->
                    navController.navigate("${Routes.ROSTER_VIEW}/$id/${Uri.encode(name)}")
                },
                onOpenDiscovery = { navController.navigate(Routes.CHANNEL_DISCOVERY) },
            )
        }
        composable(
            "${Routes.CHANNEL_DISCOVERY}?${Routes.CHANNEL_CREATE_ARG}={${Routes.CHANNEL_CREATE_ARG}}",
            arguments = listOf(
                navArgument(Routes.CHANNEL_CREATE_ARG) {
                    type = NavType.BoolType
                    defaultValue = false
                },
            ),
        ) { entry ->
            val activity = LocalActivity.current as ComponentActivity
            val nodeVm: NodeViewModel = viewModel(viewModelStoreOwner = activity)
            ChannelDiscoveryScreen(
                nodeVm = nodeVm,
                onBack = { navController.popBackStack() },
                onOpenChannel = { navController.navigate("${Routes.CHANNEL}/$it") },
                startCreating = entry.arguments?.getBoolean(Routes.CHANNEL_CREATE_ARG) == true,
            )
        }
        composable("${Routes.CHANNEL}/{channel}") { entry ->
            val activity = LocalActivity.current as ComponentActivity
            val nodeVm: NodeViewModel = viewModel(viewModelStoreOwner = activity)
            ChannelScreen(
                nodeVm = nodeVm,
                channelHex = entry.arguments?.getString("channel").orEmpty(),
                onBack = { navController.popBackStack() },
            )
        }
        composable(Routes.GROUPS) {
            val activity = LocalActivity.current as ComponentActivity
            val nodeVm: NodeViewModel = viewModel(viewModelStoreOwner = activity)
            GroupsScreen(
                nodeVm = nodeVm,
                onBack = { navController.popBackStack() },
                onOpenGroup = { gid, name ->
                    navController.navigate("${Routes.GROUP_CHAT}/$gid/${Uri.encode(name)}")
                },
            )
        }
        composable("${Routes.GROUP_CHAT}/{gid}/{name}") { entry ->
            val activity = LocalActivity.current as ComponentActivity
            val nodeVm: NodeViewModel = viewModel(viewModelStoreOwner = activity)
            val gid = entry.arguments?.getString("gid").orEmpty()
            val name = Uri.decode(entry.arguments?.getString("name").orEmpty())
            GroupChatScreen(
                nodeVm = nodeVm,
                groupIdHex = gid,
                groupName = name,
                onBack = { navController.popBackStack() },
            )
        }
        composable("${Routes.ROSTER_VIEW}/{id}/{name}") { entry ->
            val activity = LocalActivity.current as ComponentActivity
            val nodeVm: NodeViewModel = viewModel(viewModelStoreOwner = activity)
            val id = entry.arguments?.getString("id").orEmpty()
            val name = Uri.decode(entry.arguments?.getString("name").orEmpty())
            RosterViewScreen(
                rosterIdHex = id,
                rosterName = name,
                nodeVm = nodeVm,
                onBack = { navController.popBackStack() },
            )
        }
        composable(Routes.NET) {
            val activity = LocalActivity.current as ComponentActivity
            val nodeVm: NodeViewModel = viewModel(viewModelStoreOwner = activity)
            NetSettingsScreen(
                nodeVm = nodeVm,
                onBack = { navController.popBackStack() },
                incomingLink = nodeLink,
                onIncomingLinkTaken = { nodeLink = null },
                onOpenNode = { node ->
                    openNode.target = node
                    navController.navigate(Routes.NODE) { launchSingleTop = true }
                },
                onOwnServer = { navController.navigate(Routes.NODE_SETUP) { launchSingleTop = true } },
            )
        }
        composable(Routes.NODE_SETUP) {
            val activity = LocalActivity.current as ComponentActivity
            val nodeVm: NodeViewModel = viewModel(viewModelStoreOwner = activity)
            NodeSetupScreen(
                nodeVm = nodeVm,
                onBack = { navController.popBackStack(Routes.NODE_SETUP, inclusive = true) },
                onOpenNode = { node ->
                    openNode.target = node
                    navController.navigate(Routes.NODE) {
                        popUpTo(Routes.NODE_SETUP) { inclusive = true }
                        launchSingleTop = true
                    }
                },
            )
        }
        composable(Routes.NODE) {
            val activity = LocalActivity.current as ComponentActivity
            val nodeVm: NodeViewModel = viewModel(viewModelStoreOwner = activity)
            NodeScreen(
                node = openNode.target,
                nodeVm = nodeVm,
                onBack = { navController.popBackStack(Routes.NODE, inclusive = true) },
                onMoved = { openNode.target = it },
            )
        }
        composable("${Routes.CHAT}/{hash}/{name}") { entry ->
            val activity = LocalActivity.current as ComponentActivity
            val nodeVm: NodeViewModel = viewModel(viewModelStoreOwner = activity)
            val hash = entry.arguments?.getString("hash").orEmpty()
            val name = shownName(nodeVm, hash, Uri.decode(entry.arguments?.getString("name").orEmpty()))
            CompositionLocalProvider(LocalNavAnimatedScope provides this) {
                ChatScreen(
                    peerHashHex = hash,
                    peerName = name,
                    onBack = { navController.popBackStack() },
                    onVerify = {
                        navController.navigate("${Routes.VERIFY}/$hash/${Uri.encode(name)}")
                    },
                    nodeVm = nodeVm,
                    onOpenChannel = { channelHex -> navController.navigate("${Routes.CHANNEL}/$channelHex") },
                )
            }
        }
        composable("${Routes.VERIFY}/{hash}/{name}") { entry ->
            val activity = LocalActivity.current as ComponentActivity
            val nodeVm: NodeViewModel = viewModel(viewModelStoreOwner = activity)
            val hash = entry.arguments?.getString("hash").orEmpty()
            val name = shownName(nodeVm, hash, Uri.decode(entry.arguments?.getString("name").orEmpty()))
            CompositionLocalProvider(LocalNavAnimatedScope provides this) {
                VerifyScreen(
                    peerHashHex = hash,
                    peerName = name,
                    onBack = { navController.popBackStack() },
                    nodeVm = nodeVm,
                    // TASK-678: blocked or deleted on its card, the chat is gone as well.
                    onGone = { navController.popBackStack(Routes.MAIN, inclusive = false) },
                )
            }
        }
    }
    }
    }
    }
        // A-S1-S4b: the global desync prompt over the current screen.
        DesyncDialog(rootNodeVm)
        // ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH: global accept/decline prompt
        // for pushed invites, hosted the same way as the desync prompt.
        RosterInviteDialog(rootNodeVm)
        // TASK-361: a peer's request for a pair bug report.
        org.min.android.ui.about.DiagPairDialog(rootNodeVm)
        // TASK-420 (b): the install of a received APK, across the trip to the system switch.
        org.min.android.ui.chat.ApkInstallDialog(org.min.android.MinApp.from(rootActivity).apkInstall)
        // TASK-516: a failure an action left in NodeUiState.error, over any screen.
        ErrorNoticeHost(
            error = rootUi.error,
            onShown = rootNodeVm::clearError,
            modifier = Modifier.align(Alignment.BottomCenter),
        )
    }
    }
}

/** The start route of the graph [NavHost] set before, or null before the first one. */
/**
 * TASK-678: the contact's name as the chat list has it now, else the one the
 * route carried. The card renames the contact while its chat waits under it,
 * and the route's name would bring the old one back. Saved keeps the route's
 * ("Saved"): the list names that chat by the user's own address, and
 * until that address is read nothing is taken from the list.
 */
@Composable
internal fun shownName(nodeVm: NodeViewModel, hash: String, routeName: String): String {
    val live by remember(nodeVm, hash) {
        nodeVm.state
            .map { st ->
                // While the own address is unknown, Saved cannot be told apart: keep the route's.
                val saved = st.savedChatHash ?: return@map null
                st.chats.firstOrNull { it.peerHashHex == hash && !hash.equals(saved, ignoreCase = true) }?.name
            }
            .distinctUntilChanged()
    }.collectAsStateWithLifecycle(initialValue = null)
    return live?.takeIf { it.isNotBlank() } ?: routeName
}

private fun NavHostController.startRouteOrNull(): String? =
    try {
        graph.startDestinationRoute
    } catch (_: IllegalStateException) {
        null
    }
