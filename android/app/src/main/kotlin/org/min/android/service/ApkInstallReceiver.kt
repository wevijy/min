// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import androidx.core.content.IntentCompat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.min.android.MinApp
import java.io.OutputStream

/**
 * TASK-420 (b): the installer's answer to a committed session. Not exported:
 * only the [PendingIntent] Min hands the installer reaches it.
 */
class ApkInstallReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        MinApp.from(context).apkInstall.onStatus(
            status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE),
            message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE),
            confirm = IntentCompat.getParcelableExtra(intent, Intent.EXTRA_INTENT, Intent::class.java),
        )
    }
}

/** [InstallSessions] over the platform `PackageInstaller`. */
class PlatformInstallSessions(private val context: Context) : InstallSessions {
    override fun open(size: Long): InstallSession {
        val installer = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
        params.setSize(size)
        val id = installer.createSession(params)
        return Platform(context, id, installer.openSession(id), size)
    }

    private class Platform(
        private val context: Context,
        private val id: Int,
        private val session: PackageInstaller.Session,
        private val size: Long,
    ) : InstallSession {
        override suspend fun write(sink: suspend (OutputStream) -> Unit) {
            val out = withContext(Dispatchers.IO) { session.openWrite(ENTRY, 0, size) }
            out.use {
                sink(it)
                withContext(Dispatchers.IO) { session.fsync(it) }
            }
        }

        override fun commit() {
            // Mutable: the installer adds the status extras. Explicit, so
            // nobody else can fill it in or receive it.
            val answer = PendingIntent.getBroadcast(
                context,
                id,
                Intent(context, ApkInstallReceiver::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
            )
            session.commit(answer.intentSender)
            session.close()
        }

        override fun abandon() {
            session.abandon()
        }
    }

    private companion object {
        /** The entry name inside the session; one APK, so any name. */
        const val ENTRY = "base.apk"
    }
}
