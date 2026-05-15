package org.min.android

import android.app.Application
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import androidx.core.content.ContextCompat
import org.min.android.service.MinService
import uniffi.min_ffi.NodeApi

/**
 * Application + interim DI-holder (Phase 4c, pre-Service).
 *
 * `nodeApi` — app-scoped singleton (lifetime = process). НЕ закрывается
 * (`.use{}`) намеренно: tokio-runtime внутри живёт всё время работы приложения;
 * владение уедет в MinService в Phase 4d. SharedPreferences `min_prefs`
 * хранит флаг онбординга и имя активной identity.
 */
class MinApp : Application() {

    override fun onCreate() {
        super.onCreate()
        // Persistent across Activity: mesh-доставка не должна прерываться при
        // закрытии UI (blueprint decision 8). Service сам зовёт startForeground.
        ContextCompat.startForegroundService(this, Intent(this, MinService::class.java))
    }

    val nodeApi: NodeApi by lazy { NodeApi(filesDir.absolutePath) }

    val prefs: SharedPreferences by lazy {
        getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    }

    var isOnboarded: Boolean
        get() = prefs.getBoolean(KEY_ONBOARDED, false)
        set(value) = prefs.edit().putBoolean(KEY_ONBOARDED, value).apply()

    var activeIdentity: String?
        get() = prefs.getString(KEY_ACTIVE_ID, null)
        set(value) = prefs.edit().putString(KEY_ACTIVE_ID, value).apply()

    var lastNodeAddress: String?
        get() = prefs.getString(KEY_LAST_ADDR, null)
        set(value) = prefs.edit().putString(KEY_LAST_ADDR, value).apply()

    companion object {
        private const val PREFS = "min_prefs"
        const val KEY_ONBOARDED = "onboarded"
        const val KEY_ACTIVE_ID = "active_identity"
        const val KEY_LAST_ADDR = "last_node_address"

        fun from(context: Context): MinApp = context.applicationContext as MinApp
    }
}
