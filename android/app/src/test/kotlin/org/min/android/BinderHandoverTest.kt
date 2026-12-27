// SPDX-License-Identifier: Apache-2.0
package org.min.android

import android.content.ServiceConnection
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.After
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.di.AppContainer
import org.min.android.service.MinBinder
import org.min.android.service.MinService
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config
import uniffi.min_ffi.NoHandle
import uniffi.min_ffi.NodeApi

/**
 * TASK-881: when Android opens Min over a Min already on screen (the task is
 * cleared and started again), the new activity starts and binds before the old
 * one stops. The old one's stop took the service away from the new one: the
 * screen stood still while messages came in as notifications.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class BinderHandoverTest {

    private val binder = MinBinder(
        nodeApi = NodeApi(NoHandle),
        events = MutableSharedFlow(),
        transportError = MutableSharedFlow(),
        peers = MutableStateFlow(emptySet()),
        nodeDowns = MutableStateFlow(0L),
        contentLost = MutableStateFlow(0),
        toldNow = { emptyList() },
        service = MinService(),
    )

    @After
    fun drop() = AppContainer.setBinder(null)

    /** A started activity the service has answered. */
    private fun bound(): ActivityController<MainActivity> {
        val controller = Robolectric.buildActivity(MainActivity::class.java).create().start()
        val activity = controller.get()
        MainActivity::class.java.getDeclaredField("bound").apply { isAccessible = true }.setBoolean(activity, true)
        val connection = MainActivity::class.java.getDeclaredField("connection").apply { isAccessible = true }
        (connection.get(activity) as ServiceConnection).onServiceConnected(null, binder)
        return controller
    }

    @Test
    fun an_old_activity_that_stops_late_leaves_the_service_to_the_new_one() {
        val old = bound()
        val new = bound()
        old.stop()
        assertSame("the screen shown lost the service", binder, AppContainer.binder.value)
        new.stop()
        assertNull("nothing is shown, so nothing holds the service", AppContainer.binder.value)
    }
}
