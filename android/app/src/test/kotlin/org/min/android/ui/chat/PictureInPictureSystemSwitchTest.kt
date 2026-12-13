// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.app.AppOpsManager
import android.content.pm.PackageManager
import android.os.Process
import androidx.activity.ComponentActivity
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.security.AppLockVault
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadow.api.Shadow
import org.robolectric.shadows.ShadowAppOpsManager

/**
 * TASK-719 (design audit №6): with picture-in-picture turned off for Min in
 * the system settings, the player's button did nothing — the system refused
 * and the refusal went only to the log. The button is not offered then.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [30])
class PictureInPictureSystemSwitchTest {

    private val app = RuntimeEnvironment.getApplication()

    @Before
    fun theDeviceHasTheWindow() {
        shadowOf(app.packageManager).setSystemFeature(PackageManager.FEATURE_PICTURE_IN_PICTURE, true)
        MinApp.from(app).prefs.edit().putBoolean(AppLockVault.KEY_ENABLED, false).commit()
    }

    @Test
    fun design_audit_p1_pip_not_offered_when_the_system_turned_it_off() {
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        val pip = VideoPictureInPicture(activity)
        assertTrue("control: offered while the system allows it", pip.offered)

        val ops = Shadow.extract<ShadowAppOpsManager>(app.getSystemService(AppOpsManager::class.java))
        ops.setMode(AppOpsManager.OPSTR_PICTURE_IN_PICTURE, Process.myUid(), app.packageName, AppOpsManager.MODE_ERRORED)
        assertFalse("the system's switch is off: no button that does nothing", pip.offered)
    }
}
