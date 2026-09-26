// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * REFACTOR-3: общий helper для получения / создания AES-256-GCM
 * master-ключа в `AndroidKeyStore`. До рефакторинга три одинаковые
 * приватные пары `masterKey()` + `specBuilder()` жили в
 * [org.min.android.AppLockSealer], [org.min.android.PrefSealer] и
 * [org.min.android.IdentityDek].
 *
 * **Key-isolation сохраняется через `alias`** — это осознанная политика
 * (compromise/wipe одного домена не затрагивает другой; нет
 * cross-domain GCM-IV-reuse). Aliases по доменам:
 *  - `min_applock_pin_master` — app-lock PIN credential
 *  - `min_sec1c_prefs_master` — SEC-1c sealed prefs (contacts/aliases)
 *  - `min_sec1_dek_master` — SEC-1 device-DEK wrap-key
 *
 * Strong-Box на API 28+ (minSdk=26) пробуем оппортунистически; при
 * отсутствии (эмулятор / устройство без StrongBox) — TEE-fallback.
 * `setUserAuthenticationRequired(false)` — на boot identity грузится
 * в Foreground Service без UI, biometric-gate здесь невозможен
 * конструктивно (см. SEC-1 carry).
 */
private const val KEYSTORE = "AndroidKeyStore"

/**
 * `UI-EVENT-REDUCE-BLOCKS-MAIN-ON-KEYSTORE`: кэш handle'ов по alias.
 *
 * Каждый seal/unseal открывал `AndroidKeyStore` заново
 * (`KeyStore.getInstance(...).load(null)` + `getEntry`), а редьюсер событий
 * делает их пачками на главном потоке: `refreshGroups` — 3 на группу и
 * зовётся из reduce с шести сайтов, `nameFor()` — до двух на входящее
 * сообщение, входящий announce — ещё пара. `SecretKey` из
 * `AndroidKeyStore` — не сам ключ, а ссылка на него в TEE: материал наружу
 * не выходит, кэшируется только handle.
 */
private val masterKeyCache = ConcurrentHashMap<String, SecretKey>()

/**
 * Вернуть существующий или создать новый AES-256-GCM `SecretKey`
 * для `alias` в `AndroidKeyStore`. Идемпотентно по alias.
 */
internal fun getOrCreateKeystoreMasterKey(alias: String): SecretKey =
    cachedMasterKey(alias, ::loadOrCreateKeystoreMasterKey)

/**
 * Шов кэша: [load] зовётся не более одного раза на alias. Отдельной функцией,
 * потому что `AndroidKeyStore` в plain-JVM недоступен, а «сколько раз мы
 * полезли в хранилище» — ровно то, что здесь чинится, и проверить это надо.
 */
internal fun cachedMasterKey(alias: String, load: (String) -> SecretKey): SecretKey =
    // `computeIfAbsent`, а не `getOrPut`: второй — это get-затем-put, и на гонке
    // (редьюсер + композиция читают запечатанное с разных потоков) загрузчик
    // отработал бы дважды, вернув двум вызывающим разные handle'ы.
    masterKeyCache.computeIfAbsent(alias) { load(it) }

private fun loadOrCreateKeystoreMasterKey(alias: String): SecretKey {
    val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
    (ks.getEntry(alias, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
    val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
    // StrongBox только API 28+ (minSdk=26): SDK_INT-guard, чтобы lint
    // понимал условие (а не raw-вызов с NewApi-долгом).
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        try {
            gen.init(specBuilder(alias).setIsStrongBoxBacked(true).build())
            return gen.generateKey()
        } catch (_: Exception) {
            // StrongBox отсутствует (эмулятор/устройство) → TEE-fallback.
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
