package org.min.android

import android.app.Application
import android.content.Context
import android.content.SharedPreferences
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

    companion object {
        private const val PREFS = "min_prefs"
        const val KEY_ONBOARDED = "onboarded"
        const val KEY_ACTIVE_ID = "active_identity"

        fun from(context: Context): MinApp = context.applicationContext as MinApp
    }
}
