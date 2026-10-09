// SPDX-License-Identifier: Apache-2.0
package org.min.android

import android.content.SharedPreferences
import android.util.Base64
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import org.min.android.security.getOrCreateKeystoreMasterKey
import timber.log.Timber

/**
 * SEC-1c: sealing of sensitive values in `min_prefs.xml` at rest.
 *
 * Threat model — the same as SEC-1 ([IdentityDek]): offline extraction of the
 * disk / forensic image / `adb backup` (already `allowBackup=false`) / reading of
 * `filesDir` by another app. SEC-1 seals `<name>.identity`
 * (Tier-1) and message bodies (Tier-2); SEC-1c closes Tier-3 — the **address
 * book** (`contact.<hash>` → human alias). It is a social graph: the link
 * dest-hash ↔ name de-anonymises network metadata under offline access.
 *
 * **Scope v1 — the address book; META-1 (2026-09-26) added scalars**
 * [MinApp.SEALED_PREF_KEYS]: node addresses and the name of the active identity. The argument
 * "a public address is not a secret" was rejected by the decision 2026-09-25: on disk
 * it gives forensic access the link device↔node. The argument "the identity's name is already
 * visible in the file name" is outdated since SEC-13 (file names are salted).
 *
 * The crypto scheme is verbatim [IdentityDek] (proven on-device), but a **separate
 * Keystore alias** (key isolation: a compromise / wipe of one domain
 * does not touch the other; no cross-domain GCM-IV reuse). The DEK indirection from
 * [IdentityDek] is NOT needed here (it exists for the raw bytes of the Rust FFI;
 * Kotlin-internal sealing does not cross the FFI) → a direct Keystore cipher,
 * per value: `"s1c:" + base64(iv ‖ ct)`, a fresh 12-byte GCM IV for each
 * value.
 *
 * The error policy differs from [IdentityDek] (there a loud throw: an identity that
 * is unreadable → a crash is more honest than a silent loss). Here the domain is different: one
 * broken sealed contact must NOT brick the whole book. The policy is **log + null**
 * (treated as absent: the contact degrades to a hex placeholder, the book
 * stays alive). This decisive domain difference is therefore put in the KDoc.
 *
 * Verification boundary (honest, as for SEC-1 Tier-2): the crypto primitive is
 * Keystore AES-256-GCM, the same mechanism as SEC-1 (on-device proof in
 * this slice — a different key, format and call site, not the SEC-1 precedent);
 * the decorator and the legacy migration are plain-JVM unit-locked ([ValueSealer] seam,
 * `SealingContactPrefsTest`).
 */
interface ValueSealer {
    /** Encrypt a UTF-8 string. Returns an opaque body (without the sentinel). */
    fun seal(plaintext: String): String

    /** Decrypt a body. `null` on any crypto error (a damaged / foreign format). */
    fun unseal(blob: String): String?
}

/**
 * The sealed view of [prefs] (SEC-1c): values sealed by [PrefSealer], legacy
 * plaintext migrated on read, writes queued with `apply()`. TASK-213: this
 * adapter was written out inline six times; it has one owner now.
 */
fun sealedContactPrefs(prefs: SharedPreferences): ContactPrefs = SealingContactPrefs(
    object : ContactPrefs {
        override fun getString(key: String): String? = prefs.getString(key, null)
        override fun putString(key: String, value: String) {
            prefs.edit().putString(key, value).apply()
        }
        override fun remove(key: String) {
            prefs.edit().remove(key).apply()
        }
    },
    PrefSealer,
)

/**
 * A decorator for [ContactPrefs]: transparently seals values through
 * [ValueSealer] and migrates legacy plaintext on read.
 *
 * The sentinel `"s1c:"` belongs to the decorator, NOT to the sealer: `unseal→null`
 * is ambiguous (legacy plaintext vs corrupt ciphertext), while the reactions differ
 * (migrate vs treat-as-missing) — they can be told apart only by the presence
 * of the prefix before the call to unseal.
 */
class SealingContactPrefs(
    private val inner: ContactPrefs,
    private val sealer: ValueSealer,
) : ContactPrefs {

    /**
     * TASK-190: last opened value per key, keyed by the stored blob. Names are
     * read in composition, and each unseal is a Keystore decrypt on the main
     * thread. Every seal writes a fresh blob (fresh GCM IV), so a blob that
     * matches the cached one is the same value; a write through any other
     * decorator over the same prefs changes the blob and is re-opened.
     */
    private val opened = ConcurrentHashMap<String, Pair<String, String?>>()

    override fun getString(key: String): String? {
        val raw = inner.getString(key) ?: return null
        if (raw.startsWith(PREF_SEAL_SENTINEL)) {
            opened[key]?.let { (blob, value) -> if (blob == raw) return value }
            // Sealed (current or broken). unseal→null = corrupt →
            // log + treat as missing (the contact becomes a hex placeholder, the book stays alive).
            val value = sealer.unseal(raw.removePrefix(PREF_SEAL_SENTINEL))
            opened[key] = raw to value
            return value
        }
        // Legacy plaintext (before SEC-1c): return it as is AND at once
        // rewrite it sealed — a one-time transparent migration on
        // read (like SEC-1 Tier-1 S2). Only this path can break silently —
        // it is covered by an explicit test.
        inner.putString(key, PREF_SEAL_SENTINEL + sealer.seal(raw))
        return raw
    }

    override fun putString(key: String, value: String) {
        inner.putString(key, PREF_SEAL_SENTINEL + sealer.seal(value))
    }

    override fun remove(key: String) = inner.remove(key)
}

/**
 * Prefix marking a sealed pref value. Shared by [SealingContactPrefs] and
 * [SealingLockStore]: both decorators write the same `min_prefs` file, so
 * a value written by one must read back through the other.
 */
internal const val PREF_SEAL_SENTINEL = "s1c:"

/**
 * META-1: [LockStore] decorator that seals the string values of [sealedKeys]
 * and passes every other key through. [BackupRestore] writes
 * `active_identity` through a [LockStore] (one atomic commit with the
 * onboarding flags), so sealing only in [MinApp]'s accessors would leave that
 * path writing plaintext.
 *
 * Read policy mirrors [SealingContactPrefs]: legacy plaintext is returned and
 * resealed at once; a sealed value that fails to open reads as missing.
 */
class SealingLockStore(
    private val inner: LockStore,
    private val sealer: ValueSealer,
    private val sealedKeys: Set<String>,
) : LockStore {

    override fun string(key: String): String? {
        val raw = inner.string(key) ?: return null
        if (key !in sealedKeys) return raw
        if (raw.startsWith(PREF_SEAL_SENTINEL)) {
            return sealer.unseal(raw.removePrefix(PREF_SEAL_SENTINEL))
        }
        inner.write(strings = mapOf(key to PREF_SEAL_SENTINEL + sealer.seal(raw)))
        return raw
    }

    override fun bool(key: String): Boolean = inner.bool(key)

    override fun int(key: String): Int = inner.int(key)

    override fun write(
        strings: Map<String, String?>,
        bools: Map<String, Boolean>,
        ints: Map<String, Int>,
    ) {
        val sealed = strings.mapValues { (key, value) ->
            if (value != null && key in sealedKeys) {
                PREF_SEAL_SENTINEL + sealer.seal(value)
            } else {
                value
            }
        }
        inner.write(sealed, bools, ints)
    }
}

/**
 * The production [ValueSealer]: AES-256-GCM on a hardware-backed Keystore key
 * (TEE / StrongBox). It mirrors [IdentityDek] (`wrap` / `unwrap`) — a separate
 * alias for the sake of key isolation. Available only on a device (there is no Keystore
 * in a plain-JVM unit test) → the logic is verified through the [ValueSealer] seam.
 */
object PrefSealer : ValueSealer {

    private const val MASTER_ALIAS = "min_sec1c_prefs_master"
    private const val GCM_TAG_BITS = 128
    private const val GCM_IV_LEN = 12 // AndroidKeyStore GCM requires exactly 12 bytes

    override fun seal(plaintext: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        // ENCRYPT without GCMParameterSpec: with a Keystore key a manual IV on
        // encrypt throws InvalidAlgorithmParameterException — the provider supplies the IV
        // (as in IdentityDek.wrap).
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKeystoreMasterKey(MASTER_ALIAS))
        val ct = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        return Base64.encodeToString(cipher.iv + ct, Base64.NO_WRAP)
    }

    override fun unseal(blob: String): String? = try {
        val packed = Base64.decode(blob, Base64.NO_WRAP)
        val iv = packed.copyOfRange(0, GCM_IV_LEN)
        val ct = packed.copyOfRange(GCM_IV_LEN, packed.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            getOrCreateKeystoreMasterKey(MASTER_ALIAS),
            GCMParameterSpec(GCM_TAG_BITS, iv),
        )
        cipher.doFinal(ct).toString(Charsets.UTF_8)
    } catch (e: Exception) {
        // A broken / foreign / truncated blob: we do not brick the book — log + null.
        Timber.w(e, "SEC-1c: unseal failed, treating contact as missing")
        null
    }
}
