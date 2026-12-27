// SPDX-License-Identifier: Apache-2.0
package org.min.android.debug

import android.graphics.Rect
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.view.InputDevice
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.inspector.WindowInspector
import androidx.activity.findViewTreeOnBackPressedDispatcherOwner
import androidx.compose.ui.node.RootForTest
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.text.AnnotatedString
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

/** One element of Min's screen, in the words of a `uiautomator` node. */
internal data class StandNode(
    val parent: Int?,
    val text: String,
    val desc: String,
    val clickable: Boolean,
    val checkable: Boolean,
    val checked: Boolean,
    val enabled: Boolean,
    val focused: Boolean,
    val bounds: Rect,
)

/** The finger did not act, and why; the stand reads it as a failed step. */
internal class StandRefused(message: String) : Exception(message)

/**
 * TASK-821: the stand's finger inside Min, debug build only. It knows only the
 * general gestures — look, touch, type, back — and nothing about messages or
 * contacts, so a new feature needs a new scene and no code here.
 *
 * MIUI refuses `adb shell input` without a Mi account. This touches Min's own
 * windows and no other app's. A touch goes through the window's ordinary
 * dispatch, so a covered or disabled button does not work for it either, and
 * two things a person could not press either are refused: a point under the
 * keyboard and a point under another window of Min.
 *
 * System dialogs, the shade and the keyboard itself are out of its reach.
 * All functions block; call them off the main thread.
 */
internal object StandUi {

    /** The screen once two looks in a row agree, or as it is after [settleMs]. */
    fun dump(settleMs: Long = SETTLE_MS): List<StandNode> {
        val until = SystemClock.uptimeMillis() + settleMs
        var last = onMain { snapshot() }
        while (SystemClock.uptimeMillis() < until) {
            Thread.sleep(LOOK_MS)
            val next = onMain { snapshot() }
            if (next == last) break
            last = next
        }
        return last
    }

    fun tap(x: Int, y: Int, holdMs: Long = TAP_MS) = stroke(x, y, x, y, holdMs)

    fun swipe(x1: Int, y1: Int, x2: Int, y2: Int, ms: Long) = stroke(x1, y1, x2, y2, ms)

    /** Types [text] at the cursor of the focused field; [replace] clears it first. */
    fun type(text: String, replace: Boolean) = onMain {
        val field = roots(front()).flatMap { nodesOf(it) }.map { it.first }.firstOrNull {
            it.config.getOrNull(SemanticsProperties.Focused) == true && SemanticsActions.SetText in it.config
        } ?: throw StandRefused("no focused text field")
        if (replace) act(field.config.getOrNull(SemanticsActions.SetText)?.action, "")
        act(field.config.getOrNull(SemanticsActions.InsertTextAtCursor)?.action, text)
    }

    /** What system Back does: closes the keyboard, else asks the front window. */
    fun back() = onMain {
        val root = front()
        if (keyboardTop(root) != null) {
            ViewCompat.getWindowInsetsController(root)?.hide(WindowInsetsCompat.Type.ime())
        } else {
            val owner = views(root).firstNotNullOfOrNull { it.findViewTreeOnBackPressedDispatcherOwner() }
                ?: throw StandRefused("the front window takes no Back")
            owner.onBackPressedDispatcher.onBackPressed()
        }
    }

    private fun act(action: ((AnnotatedString) -> Boolean)?, text: String) {
        if (action?.invoke(AnnotatedString(text)) != true) throw StandRefused("the field takes no text")
    }

    private fun stroke(x1: Int, y1: Int, x2: Int, y2: Int, ms: Long) {
        val root = onMain { target(x1, y1) }
        val down = SystemClock.uptimeMillis()
        send(root, MotionEvent.ACTION_DOWN, down, x1, y1)
        val moves = if (x1 == x2 && y1 == y2) 0 else (ms / MOVE_MS).toInt().coerceAtLeast(2)
        for (i in 1..moves) {
            Thread.sleep(MOVE_MS)
            send(root, MotionEvent.ACTION_MOVE, down, x1 + (x2 - x1) * i / moves, y1 + (y2 - y1) * i / moves)
        }
        if (moves == 0) Thread.sleep(ms)
        send(root, MotionEvent.ACTION_UP, down, x2, y2)
    }

    private fun send(root: View, action: Int, downAt: Long, x: Int, y: Int) = onMain {
        val at = IntArray(2).also(root::getLocationOnScreen)
        val event = MotionEvent.obtain(
            downAt, SystemClock.uptimeMillis(), action, (x - at[0]).toFloat(), (y - at[1]).toFloat(), 0,
        )
        event.source = InputDevice.SOURCE_TOUCHSCREEN
        try {
            root.dispatchTouchEvent(event)
        } finally {
            event.recycle()
        }
    }

    /** The front window, if a person's finger at this point would reach it. */
    private fun target(x: Int, y: Int): View {
        val root = front()
        keyboardTop(root)?.let { if (y >= it) throw StandRefused("$x,$y is under the keyboard") }
        val top = WindowInspector.getGlobalWindowViews().lastOrNull { it.isShown && screenRect(it).contains(x, y) }
        if (top !== root) throw StandRefused("$x,$y is under another window, or outside of the front one")
        return root
    }

    /** The window that holds the focus: with none, something else is on top of Min. */
    private fun front(): View =
        WindowInspector.getGlobalWindowViews().lastOrNull { it.isShown && it.hasWindowFocus() }
            ?: throw StandRefused(NOT_FOREGROUND)

    private fun keyboardTop(root: View): Int? {
        val insets = ViewCompat.getRootWindowInsets(root) ?: return null
        if (!insets.isVisible(WindowInsetsCompat.Type.ime())) return null
        val height = insets.getInsets(WindowInsetsCompat.Type.ime()).bottom
        return if (height > 0) screenRect(root).bottom - height else null
    }

    private fun screenRect(view: View): Rect {
        val at = IntArray(2).also(view::getLocationOnScreen)
        return Rect(at[0], at[1], at[0] + view.width, at[1] + view.height)
    }

    private fun views(view: View): Sequence<View> = sequence {
        yield(view)
        if (view is ViewGroup) for (i in 0 until view.childCount) yieldAll(views(view.getChildAt(i)))
    }

    private fun roots(window: View): List<RootForTest> =
        views(window).filter { it.isShown }.filterIsInstance<RootForTest>().toList()

    private fun snapshot(): List<StandNode> {
        val window = front()
        val at = IntArray(2).also(window::getLocationOnScreen)
        val out = ArrayList<StandNode>()
        for (root in roots(window)) {
            val base = out.size
            for ((node, parent) in nodesOf(root)) out += describe(node, parent?.plus(base), at)
        }
        return out
    }

    /** Visible nodes in document order with the index of their parent. */
    private fun nodesOf(root: RootForTest): List<Pair<SemanticsNode, Int?>> {
        val out = ArrayList<Pair<SemanticsNode, Int?>>()
        fun walk(node: SemanticsNode, parent: Int?) {
            // Kept for reuse or measured only: a neighbouring tab, a recycled row.
            if (!node.layoutInfo.isPlaced || node.layoutInfo.isDeactivated) return
            if (SemanticsProperties.HideFromAccessibility in node.config) return
            val b = node.boundsInWindow
            val here = if (b.width > 0f && b.height > 0f) {
                out += node to parent
                out.lastIndex
            } else {
                parent
            }
            node.children.forEach { walk(it, here) }
        }
        walk(root.semanticsOwner.unmergedRootSemanticsNode, null)
        return out
    }

    private fun describe(node: SemanticsNode, parent: Int?, at: IntArray): StandNode {
        val c = node.config
        val toggle = c.getOrNull(SemanticsProperties.ToggleableState)
        val b = node.boundsInWindow
        return StandNode(
            parent = parent,
            text = (
                c.getOrNull(SemanticsProperties.EditableText)?.text?.ifEmpty { null }
                    ?: c.getOrNull(SemanticsProperties.Text)?.joinToString("\n") { it.text }
                ).orEmpty(),
            desc = c.getOrNull(SemanticsProperties.ContentDescription)?.joinToString("\n").orEmpty(),
            clickable = SemanticsActions.OnClick in c,
            checkable = toggle != null,
            checked = toggle == ToggleableState.On,
            enabled = SemanticsProperties.Disabled !in c,
            focused = c.getOrNull(SemanticsProperties.Focused) == true,
            bounds = Rect(
                b.left.toInt() + at[0], b.top.toInt() + at[1], b.right.toInt() + at[0], b.bottom.toInt() + at[1],
            ),
        )
    }

    private fun <T> onMain(block: () -> T): T {
        if (Looper.myLooper() == Looper.getMainLooper()) return block()
        val task = FutureTask(block)
        Handler(Looper.getMainLooper()).post(task)
        return try {
            task.get(MAIN_WAIT_S, TimeUnit.SECONDS)
        } catch (e: java.util.concurrent.ExecutionException) {
            throw e.cause ?: e
        }
    }

    const val NOT_FOREGROUND = "NOT FOREGROUND"
    const val TAP_MS = 40L
    private const val MOVE_MS = 16L
    private const val LOOK_MS = 50L
    private const val SETTLE_MS = 1_000L
    private const val MAIN_WAIT_S = 10L
}
