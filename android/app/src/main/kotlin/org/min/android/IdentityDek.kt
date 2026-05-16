package org.min.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import java.security.SecureRandom

/**
 * SEC-1 device-DEK provider (Slice 3). Отдаёт 32-байтовый ключ шифрования
 * данных (DEK), которым Rust (`min_crypto::at_rest`) запечатывает
 * `<name>.identity` at-rest.
 *
 * Схема (envelope-key, как `EncryptedSharedPreferences`/`MasterKey`, но без
 * deprecated `androidx.security` — KISS, контролируемо):
 *  - **Master-ключ** AES-256-GCM в `AndroidKeyStore` (hardware-backed: TEE,
 *    StrongBox если есть) — non-exportable, `setUserAuthenticationRequired
 *    (false)` (узел грузит identity на boot из Foreground Service без UI —
 *    passphrase/biometric-гейт конструктивно невозможен; biometric-toggle =
 *    carry [SEC-1], отдельный слайс со сменой FGS-on-boot архитектуры).
 *  - **DEK** = 32 случайных байта (`SecureRandom`), зашифрован master-ключом
 *    (AES/GCM/NoPadding) → `(iv, ciphertext)` в `min_prefs` (base64).
 *    Сам DEK на диск открыто НЕ ложится; защита = non-exportable Keystore.
 *
 * Threat-model: закрывает offline-извлечение диска / forensic-образ /
 * `adb backup` (уже `allowBackup=false`) / чтение filesDir другим
 * приложением. НЕ защищает от live-malware с правами процесса (тогда DEK
 * расшифровывается штатно) — осознанный trade-off за FGS-boot-прозрачность.
 *
 * Восстановление: потеря Keystore-ключа (wipe/особый сброс) = identity
 * нечитаема. Для RNS-identity это = новый адрес (приемлемо threat-model;
 * carry — опц. экспорт seed). При наличии wrapped-DEK, но фейле unwrap —
 * НЕ маскируем (loud throw): тихая потеря ключа хуже явного краша.
 */
object IdentityDek {

    private const val KEYSTORE = "AndroidKeyStore"
    private const val MASTER_ALIAS = "min_sec1_dek_master"
    private const val PREF_DEK_CT = "sec1_dek_ct"
    private const val PREF_DEK_IV = "sec1_dek_iv"
    private const val DEK_LEN = 32
    private const val GCM_TAG_BITS = 128

    @Synchronized
    fun getOrCreate(context: Context): ByteArray {
        val prefs = context.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE)
        val ctB64 = prefs.getString(PREF_DEK_CT, null)
        val ivB64 = prefs.getString(PREF_DEK_IV, null)
        if (ctB64 != null && ivB64 != null) {
            return unwrap(Base64.decode(ivB64, Base64.NO_WRAP), Base64.decode(ctB64, Base64.NO_WRAP))
        }
        // Первый запуск / апгрейд: сгенерировать DEK, обернуть, сохранить.
        val dek = ByteArray(DEK_LEN).also { SecureRandom().nextBytes(it) }
        val (iv, ct) = wrap(dek)
        prefs.edit()
            .putString(PREF_DEK_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
            .putString(PREF_DEK_CT, Base64.encodeToString(ct, Base64.NO_WRAP))
            .apply()
        return dek
    }

    private fun masterKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        (ks.getEntry(MASTER_ALIAS, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        val spec = KeyGenParameterSpec.Builder(
            MASTER_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(false)
            .build()
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        // StrongBox (API 28+) — best-effort; эмулятор/часть устройств без него.
        return try {
            gen.init(
                KeyGenParameterSpec.Builder(
                    MASTER_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .setUserAuthenticationRequired(false)
                    .setIsStrongBoxBacked(true)
                    .build(),
            )
            gen.generateKey()
        } catch (_: Exception) {
            gen.init(spec)
            gen.generateKey()
        }
    }

    private fun wrap(dek: ByteArray): Pair<ByteArray, ByteArray> {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, masterKey())
        return cipher.iv to cipher.doFinal(dek)
    }

    private fun unwrap(iv: ByteArray, ct: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, masterKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
        return cipher.doFinal(ct)
    }
}
