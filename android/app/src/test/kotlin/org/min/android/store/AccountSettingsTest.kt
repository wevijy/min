// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import android.app.Application
import android.content.Context
import android.content.SharedPreferences
import androidx.test.core.app.ApplicationProvider
import javax.crypto.spec.SecretKeySpec
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MainSourceTree
import org.min.android.MinApp
import org.min.android.addrHex
import org.min.android.security.AppLockVault
import org.min.android.security.PrefSealer
import org.min.android.security.cachedMasterKey
import org.min.android.security.forgetMasterKey
import org.min.android.security.sealedContactPrefs
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * TASK-746: the account's settings travel in its backup, and a restore takes
 * them from it: under the same account, under another, on a new phone. A
 * backup made before carries none and restores as it did (TASK-732).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class AccountSettingsTest {

    private val app = ApplicationProvider.getApplicationContext<Application>()
    private val prefs: SharedPreferences get() = app.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE)
    private fun sealed() = sealedContactPrefs(prefs)

    private val mine = addrHex("a1")
    private val other = addrHex("d4")
    private val bob = addrHex("b2")
    private val channel = addrHex("e5")
    private val group = addrHex("f6")
    private val deliveryNode = addrHex("9a")

    @Before
    fun softwareSealKey() {
        cachedMasterKey(PrefSealer.MASTER_ALIAS) { SecretKeySpec(ByteArray(32) { 7 }, "AES") }
        prefs.edit().clear().commit()
    }

    @After
    fun dropSealKey() {
        forgetMasterKey(PrefSealer.MASTER_ALIAS)
    }

    /** The account "Me" set up as its owner left it: none of the defaults. */
    private fun myAccountsSettings() {
        prefs.edit()
            .putBoolean(MinApp.KEY_SEND_READ_RECEIPTS, false)
            .putBoolean(MinApp.KEY_SEND_TYPING, false)
            .putBoolean(MinApp.KEY_ASK_NOSS, false)
            .putBoolean(MinApp.KEY_ASK_NO_FORWARD, true)
            .commit()
        sealed().putString(MinApp.KEY_NODE_ADDRS, "node.example:4242\n10.0.0.2:4242")
        sealed().putString(MinApp.KEY_PROP_NODE, deliveryNode)
        ChatPinStore(sealed()).setPinned("d:$bob", true)
        ChatMuteStore(sealed()).setMuted(bob, true)
        ChannelHideStore(sealed()).setHidden(channel, true)
        GroupStore(sealed()).setName(group, "Friends")
        ProfileStore(sealed()).setStatusText("Me", "my status")
    }

    /** The phone the backup lands on: another account's settings, or a fresh install. */
    private fun anotherPhone(fresh: Boolean) {
        prefs.edit().clear().commit()
        if (fresh) return
        prefs.edit().putBoolean(MinApp.KEY_ASK_NO_FORWARD, false).commit()
        sealed().putString(MinApp.KEY_NODE_ADDRS, "their.node:4242")
        ChatPinStore(sealed()).setPinned("d:$other", true)
        ProfileStore(sealed()).setStatusText("Them", "their status")
    }

    /** What the account's settings read as. */
    private fun settings(): List<Any?> = listOf(
        prefs.getBoolean(MinApp.KEY_SEND_READ_RECEIPTS, true),
        prefs.getBoolean(MinApp.KEY_SEND_TYPING, true),
        prefs.getBoolean(MinApp.KEY_ASK_NOSS, true),
        prefs.getBoolean(MinApp.KEY_ASK_NO_FORWARD, false),
        sealed().getString(MinApp.KEY_NODE_ADDRS),
        sealed().getString(MinApp.KEY_PROP_NODE),
        ChatPinStore(sealed()).pinned(),
        ChatMuteStore(sealed()).isMuted(bob),
        channel in ChannelHideStore(sealed()).hidden(),
        GroupStore(sealed()).nameFor(group),
        ProfileStore(sealed()).statusText("Me"),
        ProfileStore(sealed()).statusText("Them"),
    )

    /** The restore as `RestoreFlow` runs it: the snapshot (if any) applied, then the drop. */
    private fun restore(snapshot: ByteArray?, former: String?) {
        val applied = snapshot?.let { AccountSettings.restoreSnapshot(it, prefs, sealed()) }
        assertTrue(
            "the disk took the drop",
            AccountPrefs.afterRestore(
                prefs.all.keys.toSet(),
                AppLockVault.sharedStore(prefs),
                former,
                mine,
                contactsRestored = false,
                settingsRestored = applied != null,
            ),
        )
    }

    @Test
    fun a_backup_carries_the_account_settings() {
        myAccountsSettings()
        val expected = settings()
        val backup = AccountSettings.snapshot(prefs, sealed(), "Me")
        val scenes = listOf(
            Triple("the same account, this phone", false, mine),
            Triple("another account's phone", false, other),
            Triple("a new phone", true, null),
        )
        val wrong = mutableListOf<String>()
        for ((scene, fresh, former) in scenes) {
            if (former == mine) myAccountsSettings() else anotherPhone(fresh)
            if (former == mine) prefs.edit().putBoolean(MinApp.KEY_SEND_READ_RECEIPTS, true).commit()
            restore(backup, former)
            val got = settings()
            if (got != expected) wrong += "$scene: $got"
        }
        assertEquals("the restored settings are the backup's, in ${scenes.size} scenes", emptyList<String>(), wrong)
    }

    /**
     * TASK-931: the nodes came back switched off, so a person on a new phone
     * was out of reach from afar until they found the switch.
     */
    @Test
    fun a_node_in_use_is_in_use_after_the_restore() {
        myAccountsSettings()
        sealed().putString(MinApp.KEY_ACTIVE_NODES, "node.example:4242")
        prefs.edit().putBoolean(MinApp.KEY_TCP_ON, true).commit()
        val used = AccountSettings.snapshot(prefs, sealed(), "Me")
        sealed().remove(MinApp.KEY_ACTIVE_NODES)
        prefs.edit().putBoolean(MinApp.KEY_TCP_ON, false).commit()
        val saved = AccountSettings.snapshot(prefs, sealed(), "Me")

        anotherPhone(fresh = true)
        restore(used, former = null)
        assertEquals("node.example:4242", sealed().getString(MinApp.KEY_ACTIVE_NODES))
        assertTrue("the node is on", prefs.getBoolean(MinApp.KEY_TCP_ON, false))

        // Over an account whose node is on: a backup with none in use leaves none on.
        restore(saved, former = other)
        assertEquals(null, sealed().getString(MinApp.KEY_ACTIVE_NODES))
        assertEquals("the node is off", false, prefs.getBoolean(MinApp.KEY_TCP_ON, true))
    }

    @Test
    fun an_old_backup_without_settings_still_restores() {
        myAccountsSettings()
        restore(snapshot = null, former = other)
        val got = settings()
        assertEquals(
            "the phone's switches and nodes stay, the old account's pins and the rest go",
            listOf(
                false, false, false, true,
                "node.example:4242\n10.0.0.2:4242", deliveryNode,
                emptySet<String>(), false, false, null, null, null,
            ),
            got,
        )
    }

    /**
     * TASK-810: a backup made while the photo switch existed carries it among
     * its switches. The switch is retired; the backup still restores the
     * rest, and the retired switch is not written back.
     */
    @Test
    fun an_old_backup_with_the_retired_photo_switch_still_restores() {
        val out = java.io.ByteArrayOutputStream()
        java.io.DataOutputStream(out).use { data ->
            fun text(t: String) = t.toByteArray(Charsets.UTF_8).let { data.writeInt(it.size); data.write(it) }
            data.writeByte(1)
            data.writeInt(1)
            text(MinApp.KEY_NODE_ADDRS)
            text("node.example:4242")
            val switches = listOf(
                MinApp.KEY_SEND_READ_RECEIPTS to false,
                MinApp.KEY_SEND_TYPING to false,
                MinApp.KEY_ASK_NOSS to false,
                MinApp.KEY_ASK_NO_FORWARD to true,
                "strip_photo_metadata" to true,
            )
            data.writeInt(switches.size)
            for ((k, v) in switches) {
                text(k)
                data.writeBoolean(v)
            }
        }
        anotherPhone(fresh = true)
        val applied = AccountSettings.restoreSnapshot(out.toByteArray(), prefs, sealed())
        assertEquals("the snapshot is applied", true, applied != null)
        assertEquals("node.example:4242", sealed().getString(MinApp.KEY_NODE_ADDRS))
        assertEquals(true, prefs.getBoolean(MinApp.KEY_ASK_NO_FORWARD, false))
        assertEquals(false, prefs.getBoolean(MinApp.KEY_SEND_READ_RECEIPTS, true))
        assertEquals("the retired switch is not written back", false, prefs.contains(MinApp.KEY_STRIP_PHOTO_METADATA))
    }

    /** A cut snapshot changes nothing and does not count as put in place. */
    @Test
    fun a_cut_settings_snapshot_is_not_applied() {
        myAccountsSettings()
        val good = AccountSettings.snapshot(prefs, sealed(), "Me")
        anotherPhone(fresh = false)
        val before = settings()
        assertEquals(null, AccountSettings.restoreSnapshot(good.copyOf(good.size - 2), prefs, sealed()))
        assertEquals(before, settings())
    }

    /**
     * The real path: the backup writes the snapshot under its key, the
     * restore reads it under the same key, applies it, and tells the drop it
     * did.
     */
    @Test
    fun the_backup_writes_and_the_restore_reads_the_settings() {
        val export = MainSourceTree.file("ui/backup/BackupSettingsScreen.kt").readText()
        val flow = MainSourceTree.file("ui/backup/RestoreFlow.kt").readText()
        assertTrue(
            "the export writes the snapshot",
            Regex("""accountStateSet\(\s*identity,\s*SETTINGS_SNAPSHOT_KEY,\s*AccountSettings\.snapshot\(""")
                .containsMatchIn(export),
        )
        assertTrue(
            "the restore reads it",
            Regex("""accountStateRead\([^)]*SETTINGS_SNAPSHOT_KEY,\s*\)""").containsMatchIn(flow),
        )
        assertTrue(
            "the restore applies it and marks what applied",
            Regex("""settingsRestored = AccountSettings\.restoreSnapshot\(it,[^\n]*\) != null""").containsMatchIn(flow),
        )
        val drop = flow.substringAfter("AccountPrefs.afterRestore(").substringBefore("if (!dropped)")
        assertTrue("the drop is told the settings applied", "settingsRestored" in drop)
    }
}
