// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.annotation.VisibleForTesting
import java.security.KeyStore
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * REFACTOR-3: shared helper for getting / creating the AES-256-GCM
 * master key in `AndroidKeyStore`. Before the refactoring, three identical
 * private pairs `masterKey()` + `specBuilder()` lived in
 * [org.min.android.security.AppLockSealer], [org.min.android.security.PrefSealer] and
 * [org.min.android.security.IdentityDek].
 *
 * **Key isolation is preserved via `alias`** — this is a deliberate policy
 * (a compromise or wipe of one domain does not affect another; there is no
 * cross-domain GCM-IV reuse). Aliases per domain:
 *  - `min_applock_pin_master` — app-lock PIN credential
 *  - `min_sec1c_prefs_master` — SEC-1c sealed prefs (contacts/aliases)
 *  - `min_sec1_dek_master` — SEC-1 device-DEK wrap-key
 *
 * StrongBox on API 28+ (minSdk=26) is tried opportunistically; when it is
 * absent (emulator / device without StrongBox) — TEE fallback.
 * `setUserAuthenticationRequired(false)` — at boot identity loads
 * in a Foreground Service without UI, so a biometric gate here is impossible
 * by construction (see SEC-1 carry).
 */
private const val KEYSTORE = "AndroidKeyStore"

/**
 * `UI-EVENT-REDUCE-BLOCKS-MAIN-ON-KEYSTORE`: a handle cache keyed by alias.
 *
 * Each seal/unseal reopened `AndroidKeyStore`
 * (`KeyStore.getInstance(...).load(null)` + `getEntry`), and the event reducer
 * does them in batches on the main thread: `refreshGroups` — 3 per group, called
 * from reduce at six sites; `nameFor()` — up to two per incoming message; an
 * incoming announce — another pair. A `SecretKey` from `AndroidKeyStore` is not the
 * key itself but a reference to it in the TEE: the material never leaves,
 * only the handle is cached.
 */
private val masterKeyCache = ConcurrentHashMap<String, SecretKey>()

/**
 * Return the existing or create a new AES-256-GCM `SecretKey`
 * for `alias` in `AndroidKeyStore`. Idempotent per alias.
 */
internal fun getOrCreateKeystoreMasterKey(alias: String): SecretKey =
    cachedMasterKey(alias, ::loadOrCreateKeystoreMasterKey)

/**
 * Cache seam: [load] is called at most once per alias. A separate function,
 * because `AndroidKeyStore` is unavailable in plain JVM, while "how many times we
 * reached into the store" is exactly what is fixed here and must be verified.
 */
internal fun cachedMasterKey(alias: String, load: (String) -> SecretKey): SecretKey =
    // `computeIfAbsent`, not `getOrPut`: the latter is get-then-put, and on a race
    // (reducer + composition read sealed data from different threads) the loader
    // would run twice, returning different handles to two callers.
    masterKeyCache.computeIfAbsent(alias) { load(it) }

/**
 * TASK-730: a JVM test that put a software key under [alias] through
 * [cachedMasterKey] takes it back, so no later test of the same JVM seals
 * with it (`AndroidKeyStore` is absent there).
 */
@VisibleForTesting
internal fun forgetMasterKey(alias: String) {
    masterKeyCache.remove(alias)
}

private fun loadOrCreateKeystoreMasterKey(alias: String): SecretKey {
    val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
    (ks.getEntry(alias, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
    val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
    // StrongBox only on API 28+ (minSdk=26): an SDK_INT guard so that lint
    // understands the condition (rather than a raw call with a NewApi debt).
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        try {
            gen.init(specBuilder(alias).setIsStrongBoxBacked(true).build())
            return gen.generateKey()
        } catch (_: Exception) {
            // StrongBox absent (emulator/device) → TEE fallback.
        }
    }
    gen.init(specBuilder(alias).build())
    return gen.generateKey()
}

private fun specBuilder(alias: String): KeyGenParameterSpec.Builder =
    KeyGenParameterSpec.Builder(
        alias,
        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
    )
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setKeySize(256)
        .setUserAuthenticationRequired(false)
