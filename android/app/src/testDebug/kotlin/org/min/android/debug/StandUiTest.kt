// SPDX-License-Identifier: Apache-2.0
package org.min.android.debug

import android.os.Looper
import android.view.inspector.WindowInspector
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.platform.AndroidUiDispatcher
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import kotlin.coroutines.ContinuationInterceptor
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.util.ReflectionHelpers
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.Future

/** TASK-821: the stand's finger presses what a person could press, and nothing else. */
@RunWith(RobolectricTestRunner::class)
// The suite's own SDK: with 34 here the full run lost Robolectric's native graphics for
// every later class (326 failures of 2671, twice), though this class itself passed.
@Config(sdk = [35])
class StandUiTest {

    private var clicks by mutableIntStateOf(0)
    private var typed by mutableStateOf("")
    private var on by mutableStateOf(false)
    private var backs by mutableIntStateOf(0)

    /**
     * Compose posts a redraw to the main looper and remembers that it did. Robolectric empties the
     * looper between tests, so a class that ended with one posted leaves the mark set, and nothing
     * redraws in this process again: the switch test was red in two full runs (2026-12-28), and is
     * red every time with the mark set by hand.
     */
    @Before
    fun letComposeRedraw() = markRedrawPosted(false)

    private fun markRedrawPosted(posted: Boolean) {
        val main = AndroidUiDispatcher.Main[ContinuationInterceptor]!!
        listOf("scheduledTrampolineDispatch", "scheduledFrameDispatch")
            .forEach { ReflectionHelpers.setField(main, it, posted) }
    }

    private fun show(content: @Composable () -> Unit) {
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup()
        activity.get().setContent { content() }
        activity.windowFocusChanged(true)
        shadowOf(Looper.getMainLooper()).idle()
    }

    /** On a phone the newest window takes the focus by itself; Robolectric leaves it where it was. */
    private fun focusTheNewestWindow() {
        val windows = WindowInspector.getGlobalWindowViews()
        assertEquals("the screen and the dialog", 2, windows.size)
        windows.forEach {
            val root = ReflectionHelpers.callInstanceMethod<Any>(it, "getViewRootImpl")
            ReflectionHelpers.callInstanceMethod<Unit>(
                root, "windowFocusChanged",
                ReflectionHelpers.ClassParameter.from(Boolean::class.javaPrimitiveType!!, it === windows.last()),
            )
        }
        shadowOf(Looper.getMainLooper()).idle()
    }

    /** Off the main thread, as the server calls it, with the main looper running. */
    private fun <T> off(block: () -> T): T {
        val pool = Executors.newSingleThreadExecutor()
        val f: Future<T> = pool.submit(Callable { block() })
        while (!f.isDone) {
            shadowOf(Looper.getMainLooper()).idle()
            Thread.sleep(2)
        }
        shadowOf(Looper.getMainLooper()).idle()
        pool.shutdown()
        return try { f.get() } catch (e: java.util.concurrent.ExecutionException) { throw e.cause!! }
    }

    private fun ask(q: String) = JSONObject(off { StandServer.answer(q) })

    private fun press(text: String): JSONObject {
        val b = off { StandUi.dump() }.first { it.text == text }.bounds
        return ask("""{"cmd":"tap","x":${b.centerX()},"y":${b.centerY()}}""")
    }

    @Test
    fun a_tap_reaches_the_button_and_a_disabled_one_stays_silent() {
        show {
            Column {
                Box(Modifier.fillMaxWidth().height(60.dp).clickable { clicks++ }) { Text("Send") }
                Box(Modifier.fillMaxWidth().height(60.dp).clickable(enabled = false) { clicks += 100 }) { Text("Off") }
            }
        }
        assertTrue(press("Send").getBoolean("ok"))
        assertEquals(1, clicks)
        press("Off")
        assertEquals("a disabled button does nothing", 1, clicks)
    }

    @Test
    fun a_covered_button_is_not_pressed() {
        show {
            Box(Modifier.fillMaxSize()) {
                Box(Modifier.fillMaxSize().clickable { clicks += 100 }) { Text("Under") }
                Box(Modifier.fillMaxSize().clickable { clicks++ }) { Text("Over") }
            }
        }
        press("Under")
        assertEquals("the one on top took the touch", 1, clicks)
    }

    @Test
    fun a_dialog_hides_the_screen_under_it() {
        show {
            Box(Modifier.fillMaxSize().clickable { clicks += 100 }) { Text("Screen") }
            Dialog(onDismissRequest = {}) {
                Box(Modifier.height(60.dp).clickable { clicks++ }) { Text("Yes") }
            }
        }
        focusTheNewestWindow()
        val texts = off { StandUi.dump() }.map { it.text }
        assertTrue("Yes" in texts)
        assertFalse("the window under the dialog is not listed", "Screen" in texts)
        press("Yes")
        assertEquals(1, clicks)
    }

    /** The neighbouring tab is kept composed and measured, yet it is not on the screen. */
    @Test
    fun what_is_not_placed_on_the_screen_is_not_listed() {
        show {
            Column {
                Text("Chats")
                Layout({ Text("Settings") }) { measured, constraints ->
                    measured.forEach { it.measure(constraints) }
                    layout(100, 100) {}
                }
            }
        }
        val texts = off { StandUi.dump() }.map { it.text }
        assertTrue("control: the placed one is", "Chats" in texts)
        assertFalse("Settings" in texts)
    }

    @Test
    fun text_goes_to_the_focused_field_only_and_in_cyrillic() {
        show { BasicTextField(typed, { typed = it }, Modifier.fillMaxWidth().height(60.dp)) }
        val refused = ask("""{"cmd":"type","text":"нет"}""")
        assertFalse("no field has the focus yet", refused.getBoolean("ok"))
        assertEquals("", typed)

        ask("""{"cmd":"tap","x":20,"y":20}""")
        assertTrue(ask("""{"cmd":"type","text":"Привет, "}""").getBoolean("ok"))
        ask("""{"cmd":"type","text":"мир"}""")
        assertEquals("Привет, мир", typed)
        ask("""{"cmd":"type","text":"снова","replace":true}""")
        assertEquals("снова", typed)
    }

    @Test
    fun a_switch_row_is_checkable_and_tells_its_state() {
        show { Box(Modifier.fillMaxWidth().height(60.dp).toggleable(on) { on = it }) { Text("Wi-Fi") } }
        fun row() = off { StandUi.dump() }.first { it.checkable }
        assertFalse(row().checked)
        val answer = press("Wi-Fi")
        assertTrue("the finger's answer: $answer", answer.getBoolean("ok"))
        assertTrue("the touch reached the row", on)
        var looks = 1
        while (!row().checked && looks < 100) looks++
        assertTrue("the screen shows it after $looks looks", row().checked)
        val nodes = off { StandUi.dump() }
        val label = nodes.first { it.text == "Wi-Fi" }
        assertTrue("the label's parent is the row", nodes[label.parent!!].checkable)
    }

    @Test
    fun back_goes_to_the_screen() {
        show { BackHandler { backs++ }; Text("Chat") }
        assertTrue(ask("""{"cmd":"back"}""").getBoolean("ok"))
        assertEquals(1, backs)
    }

    @Test
    fun with_no_window_of_min_in_front_nothing_is_read() {
        val a = ask("""{"cmd":"dump"}""")
        assertFalse(a.getBoolean("ok"))
        assertEquals(StandUi.NOT_FOREGROUND, a.getString("error"))
    }

    @Test
    fun only_adb_is_served() {
        assertTrue(StandServer.allowed(2000))
        assertTrue(StandServer.allowed(0))
        assertFalse("another app", StandServer.allowed(10_234))
        assertFalse("Min itself", StandServer.allowed(android.os.Process.myUid().coerceAtLeast(10_000)))
    }

    /** `ui.py` accepts this shape only (`SOCKET_NAME`). */
    @Test
    fun the_socket_name_cannot_be_guessed() {
        val names = List(50) { StandServer.newName() }
        assertEquals(50, names.toSet().size)
        assertTrue(names.all { Regex("""org\.min\.android\.stand\.[0-9a-f]{32}""").matches(it) })
    }
}
