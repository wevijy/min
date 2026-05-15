package org.min.android.navigation

import androidx.activity.ComponentActivity
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import org.min.android.service.NodeViewModel
import org.min.android.ui.chats.ChatListScreen
import org.min.android.ui.identity.IdentityScreen
import org.min.android.ui.nearby.NearbyScreen
import org.min.android.ui.onboarding.OnboardingScreen
import org.min.android.ui.settings.NetSettingsScreen
import org.min.android.ui.settings.SettingsScreen

object Routes {
    const val ONBOARDING = "onboarding"
    const val MAIN = "main"
    const val IDENTITY = "identity"
    const val NET = "net"
}

/**
 * Single-activity nav. 4d: onboarding → main (bottom-tabs chats/nearby/settings)
 * → identity / net. NodeViewModel — activity-scoped (один инстанс на main+net,
 * общий peers/nearby).
 */
@Composable
fun MinNavGraph(
    isOnboarded: Boolean,
    navController: NavHostController = rememberNavController(),
) {
    NavHost(
        navController = navController,
        startDestination = if (isOnboarded) Routes.MAIN else Routes.ONBOARDING,
    ) {
        composable(Routes.ONBOARDING) {
            OnboardingScreen(
                onComplete = {
                    navController.navigate(Routes.MAIN) {
                        popUpTo(Routes.ONBOARDING) { inclusive = true }
                    }
                },
            )
        }
        composable(Routes.MAIN) {
            val activity = LocalContext.current as ComponentActivity
            val nodeVm: NodeViewModel = viewModel(viewModelStoreOwner = activity)
            var tab by rememberSaveable { mutableStateOf("chats") }
            when (tab) {
                "chats" -> ChatListScreen(nodeVm, tab) { tab = it }
                "nearby" -> NearbyScreen(nodeVm, tab) { tab = it }
                else -> SettingsScreen(
                    current = tab,
                    onTab = { tab = it },
                    onOpenIdentity = { navController.navigate(Routes.IDENTITY) },
                    onOpenNet = { navController.navigate(Routes.NET) },
                )
            }
        }
        composable(Routes.IDENTITY) {
            IdentityScreen(onBack = { navController.popBackStack() })
        }
        composable(Routes.NET) {
            val activity = LocalContext.current as ComponentActivity
            val nodeVm: NodeViewModel = viewModel(viewModelStoreOwner = activity)
            NetSettingsScreen(nodeVm = nodeVm, onBack = { navController.popBackStack() })
        }
    }
}
