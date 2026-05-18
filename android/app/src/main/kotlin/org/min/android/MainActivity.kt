package org.min.android

import android.Manifest
import android.app.AlertDialog
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import org.min.android.di.AppContainer
import org.min.android.navigation.MinNavGraph
import org.min.android.service.MinBinder
import org.min.android.service.MinService
import org.min.android.ui.applock.LockGateScreen
import org.min.android.ui.theme.MinTheme

/**
 * Единственная Activity. Биндит MinService по lifecycle (onStart/onStop) и
 * публикует binder в [AppContainer]; ViewModel'и читают его реактивно.
 * NodeApi напрямую не трогает (владелец — MinApp singleton, decision A).
 */
class MainActivity : ComponentActivity() {

    private var bound = false
    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            AppContainer.setBinder(service as? MinBinder)
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            AppContainer.setBinder(null)
        }
    }

    private val notifPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { /* silent if denied */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        maybeRequestNotifications()
        val onboarded = MinApp.from(this).isOnboarded
        val lockPrefs = MinApp.from(this).prefs
        setContent {
            MinTheme {
                Surface(
                    modifier = Modifier
                        .fillMaxSize()
                        .safeDrawingPadding(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    // MSGR-APPLOCK A3: gate перекрывает ВЕСЬ UI пока
                    // PIN не введён (только если замок включён).
                    // unlocked = сеансовый флаг (A4 ProcessLifecycleOwner
                    // сбрасывает на уход процесса в фон).
                    val vault = remember { AppLockVault.real(lockPrefs) }
                    val unlocked by AppContainer.unlocked.collectAsState()
                    if (vault.isEnabled() && !unlocked) {
                        LockGateScreen(
                            vault = vault,
                            onUnlocked = { AppContainer.setUnlocked(true) },
                        )
                    } else {
                        MinNavGraph(
                            isOnboarded = onboarded,
                            onOnboarded = ::onOnboardingComplete,
                        )
                    }
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        // До онбординга / без identity узла нет — не биндим (Service не
        // создаётся, нет idle-FGS). Тот же предикат, что и FGS-старт в MinApp.
        if (MinApp.from(this).canRunNode()) bindNode()
    }

    private fun bindNode() {
        if (bound) return
        bindService(Intent(this, MinService::class.java), connection, Context.BIND_AUTO_CREATE)
        bound = true
    }

    /** Вызывается nav-графом при завершении онбординга: поднять + забиндить узел. */
    fun onOnboardingComplete() {
        MinApp.from(this).startNodeService()
        bindNode()
    }

    override fun onStop() {
        super.onStop()
        if (bound) {
            unbindService(connection)
            bound = false
            AppContainer.setBinder(null)
        }
    }

    private fun maybeRequestNotifications() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        val granted = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.POST_NOTIFICATIONS,
        ) == PackageManager.PERMISSION_GRANTED
        if (granted) return
        // Повторный показ (юзер отклонял) → объясняем, ЗАЧЕМ нужно: FGS-узел
        // не может работать в фоне без своей нотификации.
        if (shouldShowRequestPermissionRationale(Manifest.permission.POST_NOTIFICATIONS)) {
            AlertDialog.Builder(this)
                .setMessage(R.string.perm_notif_rationale)
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
        } else {
            notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }
}
