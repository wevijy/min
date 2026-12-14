// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.identity

import javax.crypto.spec.SecretKeySpec
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.addrHex
import org.min.android.di.AppContainer
import org.min.android.security.PrefSealer
import org.min.android.security.cachedMasterKey
import org.min.android.security.forgetMasterKey
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.shadows.ShadowLooper
import uniffi.min_ffi.IdentityInfo
import uniffi.min_ffi.NoHandle
import uniffi.min_ffi.NodeApi

/**
 * TASK-733: the backup screen's model read the account's name once, when the
 * screen opened. A restore of another account from that screen left it on
 * the old name: the phrase card asked the core for the phrase of an account
 * no longer on the phone, until the screen was left.
 */
@RunWith(RobolectricTestRunner::class)
class IdentityRestoreTest {

    /** Accounts by name, each with its own address and phrase. */
    private class Accounts(private val address: Map<String, String>) : NodeApi(NoHandle) {
        override fun identityLoad(name: String) = IdentityInfo(name, "", address.getValue(name), "", "", null)
        override fun identityMnemonic(name: String): String = "phrase of $name"
    }

    @Before
    fun softwareSealKey() {
        cachedMasterKey(PrefSealer.MASTER_ALIAS) { SecretKeySpec(ByteArray(32) { 7 }, "AES") }
    }

    @After
    fun dropSealKey() = forgetMasterKey(PrefSealer.MASTER_ALIAS)

    private fun settle(done: () -> Boolean) {
        val until = System.currentTimeMillis() + 2_000
        while (System.currentTimeMillis() < until) {
            ShadowLooper.idleMainLooper()
            if (done()) return
            Thread.sleep(10)
        }
        ShadowLooper.idleMainLooper()
    }

    @Test
    fun the_backup_screen_names_the_restored_account() {
        val app = RuntimeEnvironment.getApplication() as MinApp
        val old = addrHex("c0")
        val other = addrHex("d4")
        app.installNodeApi(Accounts(mapOf("Old" to old, "Other" to other)))
        app.activeIdentity = "Old"
        val vm = IdentityViewModel(app)
        val name = { (vm.state.value as? IdentityUi.Ready)?.name }
        settle { name() == "Old" }
        assertEquals("control: the screen names the account on the phone", "Old", name())
        vm.revealMnemonic()
        settle { vm.mnemonic.value is MnemonicUi.Shown }
        assertEquals("control: its phrase", MnemonicUi.Shown("phrase of Old"), vm.mnemonic.value)

        // The restore of another account, as `RestoreFlow` finishes it.
        app.activeIdentity = "Other"
        AppContainer.accountSwapped()
        settle { name() == "Other" }

        assertEquals("the screen names the restored account", "Other", name())
        assertEquals(
            "with the restored account's address",
            other.chunked(4).joinToString(" "),
            (vm.state.value as? IdentityUi.Ready)?.hashGrouped,
        )
        assertEquals("the old account's phrase is not left open", MnemonicUi.Hidden, vm.mnemonic.value)
        vm.revealMnemonic()
        settle { vm.mnemonic.value is MnemonicUi.Shown }
        assertEquals("the phrase is the restored account's", MnemonicUi.Shown("phrase of Other"), vm.mnemonic.value)
    }
}
