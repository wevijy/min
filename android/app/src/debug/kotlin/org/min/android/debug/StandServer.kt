// SPDX-License-Identifier: Apache-2.0
package org.min.android.debug

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.net.LocalServerSocket
import android.net.LocalSocket
import android.net.Uri
import android.os.Process
import org.json.JSONArray
import org.json.JSONObject
import org.min.android.BuildConfig
import timber.log.Timber
import kotlin.concurrent.thread

/**
 * TASK-821: the line between the PC and [StandUi], debug build only. A local
 * socket: adb reaches it as `localabstract:org.min.android.stand`, nothing
 * listens on the network. Any app on the phone may connect to such a socket,
 * so the caller's uid is checked before a byte is read: only the shell and
 * root are served.
 *
 * One request per connection, one line of JSON each way:
 * `{"cmd":"dump"}` → `{"ok":true,"nodes":[…]}`, a refusal → `{"ok":false,"error":"…"}`.
 */
internal object StandServer {

    const val SOCKET = "org.min.android.stand"
    private const val SHELL_UID = 2000
    private const val READ_TIMEOUT_MS = 5_000

    fun start() {
        thread(name = "stand", isDaemon = true) {
            val server = runCatching { LocalServerSocket(SOCKET) }
                .onFailure { Timber.w(it, "stand: no socket") }
                .getOrNull() ?: return@thread
            while (true) {
                val client = runCatching { server.accept() }.getOrNull() ?: break
                runCatching { client.use(::serve) }.onFailure { Timber.w("stand: request failed: %s", it.javaClass.simpleName) }
            }
        }
    }

    fun allowed(uid: Int): Boolean = uid == SHELL_UID || uid == Process.ROOT_UID

    private fun serve(client: LocalSocket) {
        if (!allowed(client.peerCredentials.uid)) {
            Timber.w("stand: a caller that is not adb was refused")
            return
        }
        client.soTimeout = READ_TIMEOUT_MS
        val line = client.inputStream.bufferedReader().readLine() ?: return
        client.outputStream.write((answer(line) + "\n").toByteArray())
        client.outputStream.flush()
    }

    fun answer(line: String): String = try {
        val q = JSONObject(line)
        val out = JSONObject().put("ok", true)
        when (val cmd = q.getString("cmd")) {
            "version" -> out.put("sha", BuildConfig.GIT_SHA)
            "dump" -> out.put("nodes", JSONArray(StandUi.dump().map(::json)))
            "tap" -> StandUi.tap(q.getInt("x"), q.getInt("y"), q.optLong("ms", StandUi.TAP_MS))
            "swipe" -> StandUi.swipe(q.getInt("x"), q.getInt("y"), q.getInt("x2"), q.getInt("y2"), q.getLong("ms"))
            "type" -> StandUi.type(q.getString("text"), q.optBoolean("replace"))
            "back" -> StandUi.back()
            else -> throw StandRefused("unknown command: $cmd")
        }
        out.toString()
    } catch (e: Exception) {
        JSONObject().put("ok", false).put("error", e.message ?: e.javaClass.simpleName).toString()
    }

    private fun json(n: StandNode) = JSONObject()
        .put("parent", n.parent ?: JSONObject.NULL)
        .put("text", n.text)
        .put("content-desc", n.desc)
        .put("clickable", n.clickable)
        .put("checkable", n.checkable)
        .put("checked", n.checked)
        .put("enabled", n.enabled)
        .put("focused", n.focused)
        .put("bounds", n.bounds.run { "[$left,$top][$right,$bottom]" })
}

/** Starts [StandServer] with the process; holds no data. */
class StandProvider : ContentProvider() {
    override fun onCreate(): Boolean {
        StandServer.start()
        return true
    }

    override fun query(u: Uri, p: Array<String>?, s: String?, a: Array<String>?, o: String?): Cursor? = null
    override fun getType(uri: Uri): String? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, s: String?, a: Array<String>?): Int = 0
    override fun update(uri: Uri, values: ContentValues?, s: String?, a: Array<String>?): Int = 0
}
