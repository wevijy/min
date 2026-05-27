package org.min.android

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import timber.log.Timber

/**
 * SEC-1c: запечатывание чувствительных значений в `min_prefs.xml` at-rest.
 *
 * Threat-model — тот же, что SEC-1 ([IdentityDek]): offline-извлечение
 * диска / forensic-образ / `adb backup` (уже `allowBackup=false`) / чтение
 * `filesDir` другим приложением. SEC-1 запечатывает `<name>.identity`
 * (Tier-1) и тела сообщений (Tier-2); SEC-1c закрывает Tier-3 — **адресную
 * книгу** (`contact.<hash>` → человеческий alias). Это соц-граф: связка
 * dest-hash ↔ имя де-анонимизирует сетевую метадату при offline-доступе.
 *
 * **Scope v1 — только адресная книга.** Скаляры `last_node_address`/
 * `propagation_node_hex` НЕ запечатываются: код-автор задокументировал их
 * как «публичный адрес (не секрет) → plain prefs» ([MinApp.propagationNodeHex]).
 * Counter-argument (network-public ≠ at-rest-safe: plaintext на диске даёт
 * device↔address attribution forensic-доступу) вынесен в IMPROVEMENTS как
 * открытое developer-решение, не флипается молча. `active_identity` тоже
 * skip — имя identity и так утекает именем файла `<name>.identity` в
 * `filesDir`; sealing prefs-копии при незапечатанном имени файла = театр.
 *
 * Крипто-схема — дословно [IdentityDek] (proven on-device), но **отдельный
 * Keystore-alias** (key-isolation: компрометация/wipe одного домена не
 * затрагивает другой; нет cross-domain GCM-IV-reuse). DEK-indirection из
 * [IdentityDek] здесь НЕ нужна (она существует ради raw-байт для Rust-FFI;
 * Kotlin-internal sealing FFI не пересекает) → прямой Keystore-cipher
 * per-value: `"s1c:" + base64(iv ‖ ct)`, свежий 12-байтовый GCM-IV на
 * значение.
 *
 * Error-policy отличается от [IdentityDek] (там loud-throw: identity
 * нечитаема → краш честнее тихой потери). Здесь домен иной: один битый
 * sealed-контакт НЕ должен брикать всю книгу. Политика — **log + null**
 * (трактуем как отсутствующий: контакт деградирует до hex-заглушки, книга
 * жива). Решающее доменное отличие — поэтому вынесено в KDoc.
 *
 * Граница верификации (честная, как SEC-1 Tier-2): крипто-примитив =
 * Keystore AES-256-GCM, тот же механизм, что SEC-1 (on-device proof в
 * этом слайсе — другой ключ+формат+call-site, не SEC-1 precedent);
 * decorator + legacy-миграция = plain-JVM unit-locked ([ValueSealer]-шов,
 * `SealingContactPrefsTest`).
 */
interface ValueSealer {
    /** Зашифровать UTF-8 строку. Возвращает непрозрачный body (без sentinel). */
    fun seal(plaintext: String): String

    /** Расшифровать body. `null` при любой крипто-ошибке (битый/чужой формат). */
    fun unseal(blob: String): String?
}

/**
 * Декоратор [ContactPrefs]: прозрачно запечатывает значения через
 * [ValueSealer] и мигрирует legacy-plaintext при чтении.
 *
 * Sentinel `"s1c:"` принадлежит декоратору, НЕ sealer: `unseal→null`
 * двусмыслен (legacy-plaintext vs corrupt-ciphertext), а реакции разные
 * (мигрировать vs treat-missing) — различить можно только по наличию
 * префикса до вызова unseal.
 */
class SealingContactPrefs(
    private val inner: ContactPrefs,
    private val sealer: ValueSealer,
) : ContactPrefs {

    override fun getString(key: String): String? {
        val raw = inner.getString(key) ?: return null
        if (raw.startsWith(SENTINEL)) {
            // Запечатано (актуальное или битое). unseal→null = corrupt →
            // log+treat-missing (контакт станет hex-заглушкой, книга жива).
            return sealer.unseal(raw.removePrefix(SENTINEL))
        }
        // Legacy plaintext (до SEC-1c): отдать как есть И тут же
        // переписать запечатанным — one-time прозрачная миграция на
        // чтении (как SEC-1 Tier-1 S2). Тихо ломается только этот путь —
        // покрыт явным тестом.
        inner.putString(key, SENTINEL + sealer.seal(raw))
        return raw
    }

    override fun putString(key: String, value: String) {
        inner.putString(key, SENTINEL + sealer.seal(value))
    }

    override fun remove(key: String) = inner.remove(key)

    private companion object {
        const val SENTINEL = "s1c:"
    }
}

/**
 * Боевая [ValueSealer]: AES-256-GCM на hardware-backed Keystore-ключе
 * (TEE/StrongBox). Зеркалит [IdentityDek] (`wrap`/`unwrap`) — отдельный
 * alias ради key-isolation. Доступен только на устройстве (Keystore нет
 * в plain-JVM unit-тесте) → логика верифицируется через [ValueSealer]-шов.
 */
object PrefSealer : ValueSealer {

    private const val KEYSTORE = "AndroidKeyStore"
    private const val MASTER_ALIAS = "min_sec1c_prefs_master"
    private const val GCM_TAG_BITS = 128
    private const val GCM_IV_LEN = 12 // AndroidKeyStore GCM требует ровно 12 байт

    override fun seal(plaintext: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        // ENCRYPT без GCMParameterSpec: с Keystore-ключом ручной IV на
        // encrypt бросает InvalidAlgorithmParameterException — IV отдаёт
        // провайдер (как IdentityDek.wrap).
        cipher.init(Cipher.ENCRYPT_MODE, masterKey())
        val ct = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        return Base64.encodeToString(cipher.iv + ct, Base64.NO_WRAP)
    }

    override fun unseal(blob: String): String? = try {
        val packed = Base64.decode(blob, Base64.NO_WRAP)
        val iv = packed.copyOfRange(0, GCM_IV_LEN)
        val ct = packed.copyOfRange(GCM_IV_LEN, packed.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, masterKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.doFinal(ct).toString(Charsets.UTF_8)
    } catch (e: Exception) {
        // Битый/чужой/обрезанный blob: не брикаем книгу — log+null.
        Timber.w(e, "SEC-1c: unseal failed, treating contact as missing")
        null
    }

    private fun masterKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        (ks.getEntry(MASTER_ALIAS, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        // StrongBox только API 28+ (minSdk=26): SDK_INT-guard вместо
        // raw-вызова (mirror AppLockVault) — lint понимает условие.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                gen.init(specBuilder().setIsStrongBoxBacked(true).build())
                return gen.generateKey()
            } catch (_: Exception) {
                // StrongBox отсутствует (эмулятор/устройство) → TEE-fallback.
            }
        }
        gen.init(specBuilder().build())
        return gen.generateKey()
    }

    private fun specBuilder(): KeyGenParameterSpec.Builder =
        KeyGenParameterSpec.Builder(
            MASTER_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(false)
}
