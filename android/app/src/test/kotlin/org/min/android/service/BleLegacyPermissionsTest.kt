// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.min.android.MinApp
import org.junit.Before
import android.Manifest
import android.content.pm.PackageManager
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MainActivity
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * TASK-395, hypothesis 2: on Android 10–11 BLE never came up. The start-time
 * request returned early below API 31, while the radio there needs
 * FINE_LOCATION, so the radio gave up silently and the toggle showed "on"
 * (field: Redmi Note 8 Pro, Android 11). Below API 31 a scan, an advert and
 * a GATT server also need the install-time BLUETOOTH and BLUETOOTH_ADMIN,
 * which the manifest did not declare.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [30])
class BleLegacyPermissionsTest {

    /** TASK-565: the start asks only once Min is onboarded; these are such starts. */
    @Before
    fun onboarded() {
        MinApp.from(RuntimeEnvironment.getApplication()).isOnboarded = true
    }

    @Test
    fun api30_start_asks_for_the_permission_ble_needs() {
        val activity = Robolectric.buildActivity(MainActivity::class.java).create().get()
        val asked = shadowOf(activity).lastRequestedPermission?.requestedPermissions?.toList()
        assertTrue(
            "API 30: no request for FINE_LOCATION at start (asked: $asked)",
            asked.orEmpty().contains(Manifest.permission.ACCESS_FINE_LOCATION),
        )
    }

    @Test
    fun api30_manifest_declares_the_legacy_bluetooth_permissions() {
        val app = RuntimeEnvironment.getApplication()
        val requested = app.packageManager
            .getPackageInfo(app.packageName, PackageManager.GET_PERMISSIONS)
            .requestedPermissions
            .orEmpty()
            .toList()
        for (perm in listOf(Manifest.permission.BLUETOOTH, Manifest.permission.BLUETOOTH_ADMIN)) {
            assertTrue("$perm not declared (requested: $requested)", perm in requested)
        }
    }
}
