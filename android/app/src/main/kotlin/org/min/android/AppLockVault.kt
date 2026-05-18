package org.min.android

import android.annotation.SuppressLint
import android.content.SharedPreferences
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
 * MSGR-APPLOCK A2 — хранилище credential'а ([AppLockCrypto] salt‖hash)
 * + флагов, запечатанное в Keystore.
 *
 * Запечатыватель сырых байт. Шов (как SEC-1c [ValueSealer]): боевой
 * [AppLockSealer] требует Android Keystore (нет в plain-JVM) →
 * vault-логика тестируется через fake-sealer, крипто-примитив —
 * instrumented (прецедент SEC-1c [PrefSealer]/PrefSealerInstrumentedTest).
 */
interface ByteSealer {
    /** Запечатать сырые байты → непрозрачный sentineled blob. */
    fun seal(plaintext: ByteArray): String

    /** Распечатать. `null` = битый/чужой/без sentinel (порча/подмена). */
    fun unseal(blob: String): ByteArray?
}

/**
 * Боевой [ByteSealer]: AES-256-GCM на hardware-backed Keystore-ключе.
 * Крипто-схема дословно [PrefSealer] (proven on-device), но **отдельный
 * alias** `min_applock_pin_master` (key-isolation: wipe/компрометация
 * app-lock-домена не затрагивает SEC-1/SEC-1c; нет cross-domain
 * GCM-IV-reuse) — та же связь, что [IdentityDek]↔[PrefSealer].
 *
 * Отличие от SEC-1c: sentinel `"s1c_pin:"` живёт **в sealer**, не в
 * декораторе. У SEC-1c декоратор различал legacy-plaintext vs
 * corrupt-ciphertext (нужен префикс ДО unseal). Здесь фича новая —
 * legacy-значений НЕТ → миграция не нужна → декоратор не нужен →
 * sentinel инкапсулирован в sealer (проще, меньше движущихся частей).
 *
 * Error-policy: log + `null` (битый blob = «PIN не задан» → vault
 * деградирует к «замок выкл», не брикает приложение; зеркало
 * [PrefSealer] log+null, не loud-throw [IdentityDek]).
 */
object AppLockSealer : ByteSealer {

    private const val KEYSTORE = "AndroidKeyStore"
    private const val MASTER_ALIAS = "min_applock_pin_master"
    private const val SENTINEL = "s1c_pin:"
    private const val GCM_TAG_BITS = 128
    private const val GCM_IV_LEN = 12 // AndroidKeyStore GCM требует ровно 12 байт

    override fun seal(plaintext: ByteArray): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        // ENCRYPT без GCMParameterSpec: с Keystore-ключом ручной IV
        // бросает InvalidAlgorithmParameterException — IV отдаёт
        // провайдер (как PrefSealer/IdentityDek.wrap).
        cipher.init(Cipher.ENCRYPT_MODE, masterKey())
        val ct = cipher.doFinal(plaintext)
        return SENTINEL + Base64.encodeToString(cipher.iv + ct, Base64.NO_WRAP)
    }

    override fun unseal(blob: String): ByteArray? {
        if (!blob.startsWith(SENTINEL)) return null
        return try {
            val packed = Base64.decode(blob.removePrefix(SENTINEL), Base64.NO_WRAP)
            val iv = packed.copyOfRange(0, GCM_IV_LEN)
            val ct = packed.copyOfRange(GCM_IV_LEN, packed.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, masterKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.doFinal(ct)
        } catch (e: Exception) {
            Timber.w(e, "APPLOCK: unseal failed, treating as no-PIN")
            null
        }
    }

    private fun masterKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        (ks.getEntry(MASTER_ALIAS, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        // StrongBox только API 28+ (minSdk=26): SDK_INT-guard вместо
        // raw-вызова — корректнее pre-existing IdentityDek/PrefSealer
        // (их NewApi-долг не чиним, surgical) и lint понимает guard.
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

/**
 * Хранилище app-lock-состояния. Шов: боевой = [SharedPreferences]
 * (атомарный `edit().apply()` — все ключи одним commit'ом), fake =
 * in-memory (plain-JVM unit). [write] пакетно-атомарен — несущий
 * инвариант для enable-flow.
 */
interface LockStore {
    fun string(key: String): String?
    fun bool(key: String): Boolean

    /**
     * Атомарно записать набор ключей (один commit). `null`-строка =
     * remove. Один commit ⇒ нельзя наблюдать частичное состояние
     * (advisor: иначе `enabled=true`-без-PIN при kill между записями
     * = вечный lockout / bypass-баг).
     */
    fun write(
        strings: Map<String, String?> = emptyMap(),
        bools: Map<String, Boolean> = emptyMap(),
    )
}

/**
 * Логика app-lock'а над [LockStore] + [ByteSealer]. Без UI/Keystore/
 * Android-зависимостей в логике → plain-JVM unit-тестируемо.
 *
 * **Атомарный enable-flow (advisor-обязательно):** замок включается
 * ТОЛЬКО вместе с записью credential'а ([setPin] — один atomic
 * [LockStore.write]). Тоггл в Settings НЕ persist'ит `enabled=true`
 * сам по себе — он лишь открывает PIN-set экран; `enabled` истинно
 * только если есть PIN. Иначе race: enabled-без-PIN ⇒ либо вечный
 * lockout, либо bypass.
 */
class AppLockVault(
    private val store: LockStore,
    private val sealer: ByteSealer,
) {
    /** Замок включён (= PIN задан и активен). */
    fun isEnabled(): Boolean = store.bool(KEY_ENABLED)

    /** Разрешена биометрическая разблокировка (опционально поверх PIN). */
    fun isBiometricEnabled(): Boolean = store.bool(KEY_BIO)

    /** Есть запечатанный credential. */
    fun hasCredential(): Boolean = store.string(KEY_CRED) != null

    /**
     * Установить PIN и атомарно включить замок. `require` дублирует
     * политику [AppLockCrypto.isValidPin] на границе vault'а (не
     * полагаемся, что caller провалидировал).
     */
    fun setPin(pin: String) {
        require(AppLockCrypto.isValidPin(pin)) { "PIN policy violation" }
        val blob = sealer.seal(AppLockCrypto.makeCredential(pin))
        store.write(
            strings = mapOf(KEY_CRED to blob),
            bools = mapOf(KEY_ENABLED to true),
        )
    }

    /** Проверить PIN. Нет credential'а / битый blob → `false`. */
    fun verify(pin: String): Boolean {
        val blob = store.string(KEY_CRED) ?: return false
        val cred = sealer.unseal(blob) ?: return false
        return AppLockCrypto.verifyPin(pin, cred)
    }

    /** Включить/выключить биометрию (только при уже заданном PIN). */
    fun setBiometricEnabled(on: Boolean) {
        store.write(bools = mapOf(KEY_BIO to (on && isEnabled())))
    }

    /**
     * Полностью отключить замок: атомарно стереть credential + флаги.
     * Также = «Забыли PIN?» (переустановка/сброс — recovery-flow
     * намеренно НЕТ, SEC-1 sealed; честно: сброс стирает замок).
     */
    fun disable() {
        store.write(
            strings = mapOf(KEY_CRED to null),
            bools = mapOf(KEY_ENABLED to false, KEY_BIO to false),
        )
    }

    companion object {
        const val KEY_ENABLED = "applock_enabled"
        const val KEY_CRED = "applock_cred_sealed"
        const val KEY_BIO = "applock_biometric"

        /** Боевой [LockStore] поверх [SharedPreferences] (атомарный edit). */
        fun sharedStore(prefs: SharedPreferences): LockStore = object : LockStore {
            override fun string(key: String): String? = prefs.getString(key, null)
            override fun bool(key: String): Boolean = prefs.getBoolean(key, false)
            // ApplySharedPref: `.commit()` ОСОЗНАННО (см. ниже —
            // security-critical atomic-enable durable к kill). Не
            // hot-path (setPin/disable, редко). Suppress документирует
            // намеренность ревью (advisor-completion-review).
            @SuppressLint("ApplySharedPref")
            override fun write(
                strings: Map<String, String?>,
                bools: Map<String, Boolean>,
            ) {
                val e = prefs.edit()
                strings.forEach { (k, v) -> if (v == null) e.remove(k) else e.putString(k, v) }
                bools.forEach { (k, v) -> e.putBoolean(k, v) }
                // commit() (sync), НЕ apply(): security-critical
                // atomic-enable. apply() планирует запись async — kill
                // между schedule и flush мог бы оставить enabled-без-PIN
                // (тот самый race, ради которого flow атомарен). Вызов
                // редкий (setPin/disable) — sync-цена пренебрежима.
                e.commit()
            }
        }

        /** Боевой vault поверх `MinApp.prefs` + Keystore-sealer. */
        fun real(prefs: SharedPreferences): AppLockVault =
            AppLockVault(sharedStore(prefs), AppLockSealer)
    }
}
