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
import java.io.File
import java.security.SecureRandom
import kotlin.concurrent.thread

/**
 * TASK-821: the line between the PC and [StandUi], debug build only. A local
 * socket, nothing listens on the network. Any app on the phone may connect to
 * such a socket, so the caller's uid is checked before a byte is read: only the
 * shell and root are served. Any app may also bind a name before Min does and
 * pose as it, so the name is drawn anew by every process and left in Min's
 * private files ([NAME_FILE]), where the PC reads it through `run-as`.
 *
 * One request per connection, one line of JSON each way:
 * `{"cmd":"dump"}` → `{"ok":true,"nodes":[…]}`, a refusal → `{"ok":false,"error":"…"}`.
 */
internal object StandServer {

    const val NAME_FILE = "stand.socket"
    private const val NAME_BYTES = 16
    private const val SHELL_UID = 2000
    private const val READ_TIMEOUT_MS = 5_000

    fun newName(): String = "org.min.android.stand." +
        ByteArray(NAME_BYTES).also(SecureRandom()::nextBytes).joinToString("") { "%02x".format(it) }

    /** [dir] is private to Min; the name is written once the socket is bound to it. */
    fun start(dir: File) {
        thread(name = "stand", isDaemon = true) {
            val name = newName()
            val server = runCatching { LocalServerSocket(name).also { File(dir, NAME_FILE).writeText(name) } }
                .onFailure { Timber.w("stand: no socket: %s", it.javaClass.simpleName) }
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
        StandServer.start(requireNotNull(context).noBackupFilesDir)
        return true
    }

    override fun query(u: Uri, p: Array<String>?, s: String?, a: Array<String>?, o: String?): Cursor? = null
    override fun getType(uri: Uri): String? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, s: String?, a: Array<String>?): Int = 0
    override fun update(uri: Uri, values: ContentValues?, s: String?, a: Array<String>?): Int = 0
}
