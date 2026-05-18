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
/**
 * IDEXPORT #1 — шов device-DEK хранилища (зеркало [ByteSealer]/[LockStore]
 * из APPLOCK). Боевой = [IdentityDek] (реальный Keystore); fake для
 * plain-JVM unit'ов flow-логики. Реальный re-wrap = instrumented
 * (прецедент SEC-1c [PrefSealer]).
 */
interface DeviceDekStore {
    /** Загрузить расшифрованный DEK; `null` = blob отсутствует. */
    fun load(): ByteArray?

    /** Перешифровать ДАННЫЙ DEK живым Keystore-мастером (re-auth B2). */
    fun store(dek: ByteArray)
}

object IdentityDek {

    private const val KEYSTORE = "AndroidKeyStore"
    private const val MASTER_ALIAS = "min_sec1_dek_master"
    // internal: [RecoverySession] атомарно зануляет ИМЕННО эти ключи в
    // едином commit'е logout'а (один prefs-файл MinApp.PREFS).
    internal const val PREF_DEK_CT = "sec1_dek_ct"
    internal const val PREF_DEK_IV = "sec1_dek_iv"
    private const val DEK_LEN = 32
    private const val GCM_TAG_BITS = 128
    private const val IDENTITY_EXT = ".identity"

    /** Расшифрованный DEK или `null`, если wrapped-blob отсутствует. */
    @Synchronized
    fun load(context: Context): ByteArray? {
        val prefs = context.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE)
        val ctB64 = prefs.getString(PREF_DEK_CT, null) ?: return null
        val ivB64 = prefs.getString(PREF_DEK_IV, null) ?: return null
        return unwrap(Base64.decode(ivB64, Base64.NO_WRAP), Base64.decode(ctB64, Base64.NO_WRAP))
    }

    /**
     * Перешифровать `dek` живым Keystore-мастером → новый `sec1_dek_*`
     * (re-auth B2-инвариант: DEK байт-идентичен, identity/messages.db
     * без re-encrypt). Мастер `min_sec1_dek_master` НЕ трогаем (advisor
     * F: hardware-bound non-extractable, удаление = лишний failure-mode).
     */
    @Synchronized
    fun store(context: Context, dek: ByteArray) {
        val (iv, ct) = wrap(dek)
        context.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE).edit()
            .putString(PREF_DEK_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
            .putString(PREF_DEK_CT, Base64.encodeToString(ct, Base64.NO_WRAP))
            .apply()
    }

    @Synchronized
    fun getOrCreate(context: Context): ByteArray {
        load(context)?.let { return it }
        // Blob пуст. Brick-guard (advisor edge-(b)): если identity-файлы
        // уже есть, но flag logout'а НЕ выставлен — это повреждённый
        // logout-write, НЕ first-install. Молча сгенерить новый random
        // DEK = sealed identity/messages.db навсегда нечитаемы (потеря
        // переписок). Loud-throw вместо тихого брика.
        val prefs = context.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE)
        val identityPresent =
            context.filesDir.listFiles { f -> f.name.endsWith(IDENTITY_EXT) }
                ?.isNotEmpty() == true
        val requiresPassphrase =
            prefs.getBoolean(RecoverySession.KEY_REQUIRES_PASSPHRASE, false)
        check(
            !RecoveryGuard.isInconsistentBrickState(
                identityFilesPresent = identityPresent,
                dekBlobPresent = false,
                requiresPassphrase = requiresPassphrase,
            ),
        ) {
            "SEC-1 DEK blob отсутствует при существующих identity-файлах " +
                "без флага recovery-logout — несогласованное состояние " +
                "(повреждённый logout). Отказ генерировать новый DEK " +
                "(иначе sealed identity/messages.db нечитаемы навсегда)."
        }
        // First-install (нет identity) ИЛИ ожидаемо после logout (re-auth
        // ещё восстановит DEK через recovery-пароль): генерируем + store.
        val dek = ByteArray(DEK_LEN).also { SecureRandom().nextBytes(it) }
        store(context, dek)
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
