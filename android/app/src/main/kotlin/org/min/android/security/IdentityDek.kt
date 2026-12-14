// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import android.annotation.SuppressLint
import android.content.Context
import android.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import java.security.SecureRandom
import org.min.android.MinApp
import org.min.android.recovery.BackupRestore
import org.min.android.recovery.RecoveryGuard
import org.min.android.recovery.RecoverySession

/**
 * SEC-1 device-DEK provider (Slice 3). Returns the 32-byte encryption key
 * of the data (DEK) with which Rust (`min_crypto::at_rest`) seals
 * `<name>.identity` at-rest.
 *
 * Scheme (envelope key, like `EncryptedSharedPreferences`/`MasterKey`, but without the
 * deprecated `androidx.security` — KISS, controllable):
 *  - **Master key** AES-256-GCM in `AndroidKeyStore` (hardware-backed: TEE,
 *    StrongBox if present) — non-exportable, `setUserAuthenticationRequired
 *    (false)` (the node loads the identity on boot from the Foreground Service without UI —
 *    passphrase/biometric gate is structurally impossible; biometric toggle =
 *    carry [SEC-1], a separate slice with a change of the FGS-on-boot architecture).
 *  - **DEK** = 32 random bytes (`SecureRandom`), encrypted with the master key
 *    (AES/GCM/NoPadding) → `(iv, ciphertext)` in `min_prefs` (base64).
 *    The DEK itself is NOT stored on disk in the clear; protection = non-exportable Keystore.
 *
 * Threat model: closes offline extraction of the disk / forensic image /
 * `adb backup` (already `allowBackup=false`) / reading filesDir by another
 * app. It does NOT protect against live malware with the process's rights (then the DEK
 * is decrypted normally) — a deliberate trade-off for FGS-boot transparency.
 *
 * Recovery: losing the Keystore key (wipe/special reset) = the identity
 * is unreadable. For the RNS identity this = a new address (acceptable under the threat model;
 * carry — optional export of the seed). If there is a wrapped DEK but the unwrap fails,
 * we do NOT mask it (loud throw): a silent key loss is worse than an explicit crash.
 */
/**
 * IDEXPORT #1 — the device-DEK storage seam (mirror of [ByteSealer]/[LockStore]
 * from APPLOCK). Production = [IdentityDek] (the real Keystore); fake for
 * plain-JVM unit tests of the flow logic. The real re-wrap = instrumented
 * (precedent SEC-1c [PrefSealer]).
 */
interface DeviceDekStore {
    /** Load the decrypted DEK; `null` = blob absent. */
    fun load(): ByteArray?

    /** Re-encrypt the GIVEN DEK with the live Keystore master (re-auth B2). */
    fun store(dek: ByteArray)
}

object IdentityDek {

    private const val MASTER_ALIAS = "min_sec1_dek_master"
    // internal: [RecoverySession] atomically zeroes exactly these keys in a
    // single logout commit (one prefs file MinApp.PREFS).
    internal const val PREF_DEK_CT = "sec1_dek_ct"
    internal const val PREF_DEK_IV = "sec1_dek_iv"
    private const val DEK_LEN = 32
    private const val GCM_TAG_BITS = 128

    /** The decrypted DEK or `null` if the wrapped blob is absent. */
    @Synchronized
    fun load(context: Context): ByteArray? {
        val prefs = context.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE)
        val ctB64 = prefs.getString(PREF_DEK_CT, null) ?: return null
        val ivB64 = prefs.getString(PREF_DEK_IV, null) ?: return null
        return unwrap(Base64.decode(ivB64, Base64.NO_WRAP), Base64.decode(ctB64, Base64.NO_WRAP))
    }

    /**
     * Re-encrypt `dek` with the live Keystore master → a new `sec1_dek_*`
     * (re-auth B2 invariant: the DEK is byte-identical, identity/messages.db
     * without re-encryption). The master `min_sec1_dek_master` is NOT touched (advisor
     * F: hardware-bound non-extractable, deletion = an extra failure mode).
     */
    @Synchronized
    @SuppressLint("ApplySharedPref")
    fun store(context: Context, dek: ByteArray) {
        val (iv, ct) = wrap(dek)
        // TASK-213: commit(), not apply(). On first install the node seals
        // identity files under this DEK right after; a queued write lost to
        // a kill would leave them without a DEK and trip the brick guard in
        // getOrCreate on the next boot. A failed write is loud, not silent.
        val written = context.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE).edit()
            .putString(PREF_DEK_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
            .putString(PREF_DEK_CT, Base64.encodeToString(ct, Base64.NO_WRAP))
            .commit()
        check(written) { "SEC-1 DEK blob was not written to disk" }
    }

    @Synchronized
    fun getOrCreate(context: Context): ByteArray {
        load(context)?.let { return it }
        // The blob is empty. Brick guard (advisor edge-(b)): if identity files
        // already exist but the logout flag is NOT set — this is a damaged
        // logout write, NOT a first install. Silently generating a new random
        // DEK = sealed identity/messages.db unreadable forever (loss of
        // conversations). A loud throw instead of a silent brick.
        val prefs = context.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE)
        // TASK-699: the key moved into the account directory; both layouts count.
        val identityPresent = BackupRestore.identityFilesPresent(context.filesDir)
        val requiresPassphrase =
            prefs.getBoolean(RecoverySession.KEY_REQUIRES_PASSPHRASE, false)
        check(
            !RecoveryGuard.isInconsistentBrickState(
                identityFilesPresent = identityPresent,
                dekBlobPresent = false,
                requiresPassphrase = requiresPassphrase,
            ),
        ) {
            "SEC-1 DEK blob is missing while identity files exist " +
                "without the recovery-logout flag — inconsistent state " +
                "(broken logout). Refusing to generate a new DEK " +
                "(otherwise sealed identity/messages.db would be unreadable forever)."
        }
        // First install (no identity) OR expected after a logout (re-auth
        // will still restore the DEK via the recovery password): generate + store.
        val dek = ByteArray(DEK_LEN).also { SecureRandom().nextBytes(it) }
        store(context, dek)
        return dek
    }

    private fun wrap(dek: ByteArray): Pair<ByteArray, ByteArray> {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKeystoreMasterKey(MASTER_ALIAS))
        return cipher.iv to cipher.doFinal(dek)
    }

    private fun unwrap(iv: ByteArray, ct: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            getOrCreateKeystoreMasterKey(MASTER_ALIAS),
            GCMParameterSpec(GCM_TAG_BITS, iv),
        )
        return cipher.doFinal(ct)
    }
}
