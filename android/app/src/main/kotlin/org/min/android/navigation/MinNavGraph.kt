package org.min.android.navigation

import androidx.compose.runtime.Composable
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import org.min.android.ui.chats.ChatsPlaceholder
import org.min.android.ui.identity.IdentityScreen
import org.min.android.ui.onboarding.OnboardingScreen

object Routes {
    const val ONBOARDING = "onboarding"
    const val CHATS = "chats"
    const val IDENTITY = "identity"
}

/** Single-activity nav. 4c: onboarding → chats(placeholder) → identity. */
@Composable
fun MinNavGraph(
    isOnboarded: Boolean,
    navController: NavHostController = rememberNavController(),
) {
    NavHost(
        navController = navController,
        startDestination = if (isOnboarded) Routes.CHATS else Routes.ONBOARDING,
    ) {
        composable(Routes.ONBOARDING) {
            OnboardingScreen(
                onComplete = {
                    navController.navigate(Routes.CHATS) {
                        popUpTo(Routes.ONBOARDING) { inclusive = true }
                    }
                },
            )
        }
        composable(Routes.CHATS) {
            ChatsPlaceholder(onOpenProfile = { navController.navigate(Routes.IDENTITY) })
        }
        composable(Routes.IDENTITY) {
            IdentityScreen(onBack = { navController.popBackStack() })
        }
    }
}
