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
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.fragment.app.FragmentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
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
class MainActivity : FragmentActivity() {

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

    // MSGR-APPLOCK A4: vault + реактивное «замок включён». `isEnabled()`
    // не реактивен сам по себе → держим snapshot-state-поле,
    // обновляемое в onStart() (возврат из фона / после включения в
    // Settings → recomposition gate'а).
    private val appLockVault by lazy { AppLockVault.real(MinApp.from(this).prefs) }
    private val lockEnabled = mutableStateOf(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // MSGR-SCRSEC v1: глобальный FLAG_SECURE на окне единственной
        // Activity — блокирует скриншоты/screen-record и затирает
        // recents-thumbnail (закрывает honest-boundary gap, явно
        // отложенный APPLOCK A4: recent-apps thumbnail-trace). Ставим
        // до setContent, чтобы окно создалось уже secure. Privacy-first
        // дефолт; Signal-style opt-out toggle = carry.
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
        maybeRequestNotifications()
        val onboarded = MinApp.from(this).isOnboarded
        lockEnabled.value = appLockVault.isEnabled()
        setContent {
            MinTheme {
                Surface(
                    modifier = Modifier
                        .fillMaxSize()
                        .safeDrawingPadding(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    // MSGR-APPLOCK A3/A4: gate перекрывает ВЕСЬ UI пока
                    // PIN не введён. `lockEnabled` = snapshot-state поле
                    // Activity (обновляется в onStart → recomposition на
                    // возврате из фона / после включения в Settings).
                    // `unlocked` = сеансовый флаг (ProcessLifecycleOwner
                    // ON_STOP → AppContainer.lock()).
                    val enabled by lockEnabled
                    val unlocked by AppContainer.unlocked.collectAsState()
                    if (enabled && !unlocked) {
                        LockGateScreen(
                            vault = appLockVault,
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
        // MSGR-APPLOCK A4: пере-читать «замок включён» на каждый ON_START
        // (возврат из фона / включили в Settings) → recomposition gate'а.
        // Relock делает ProcessLifecycleOwner ON_STOP (AppContainer.lock()).
        lockEnabled.value = appLockVault.isEnabled()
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
