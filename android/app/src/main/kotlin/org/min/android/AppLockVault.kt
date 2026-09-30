// SPDX-License-Identifier: Apache-2.0
package org.min.android

import android.annotation.SuppressLint
import android.content.SharedPreferences
import android.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.min.android.security.getOrCreateKeystoreMasterKey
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

    private const val MASTER_ALIAS = "min_applock_pin_master"
    private const val SENTINEL = "s1c_pin:"
    private const val GCM_TAG_BITS = 128
    private const val GCM_IV_LEN = 12 // AndroidKeyStore GCM требует ровно 12 байт

    override fun seal(plaintext: ByteArray): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        // ENCRYPT без GCMParameterSpec: с Keystore-ключом ручной IV
        // бросает InvalidAlgorithmParameterException — IV отдаёт
        // провайдер (как PrefSealer/IdentityDek.wrap).
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKeystoreMasterKey(MASTER_ALIAS))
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
            cipher.init(
                Cipher.DECRYPT_MODE,
                getOrCreateKeystoreMasterKey(MASTER_ALIAS),
                GCMParameterSpec(GCM_TAG_BITS, iv),
            )
            cipher.doFinal(ct)
        } catch (e: Exception) {
            Timber.w(e, "APPLOCK: unseal failed, treating as no-PIN")
            null
        }
    }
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
    fun int(key: String): Int

    /**
     * Атомарно записать набор ключей (один commit). `null`-строка =
     * remove. Один commit ⇒ нельзя наблюдать частичное состояние
     * (advisor: иначе `enabled=true`-без-PIN при kill между записями
     * = вечный lockout / bypass-баг).
     */
    fun write(
        strings: Map<String, String?> = emptyMap(),
        bools: Map<String, Boolean> = emptyMap(),
        ints: Map<String, Int> = emptyMap(),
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
    private val sleeper: suspend (Long) -> Unit = { ms -> if (ms > 0) delay(ms) },
) {
    /** Замок включён (= PIN задан и активен). */
    fun isEnabled(): Boolean = store.bool(KEY_ENABLED)

    /** Разрешена биометрическая разблокировка (опционально поверх PIN). */
    fun isBiometricEnabled(): Boolean = store.bool(KEY_BIO)

    /** Есть запечатанный credential. */
    fun hasCredential(): Boolean = store.string(KEY_CRED) != null

    /** Текущий persistent-счётчик неудачных попыток (BUG-NEW-5). */
    fun failedAttempts(): Int = store.int(KEY_FAILED)

    /**
     * `APPLOCK-FORGOT-PIN-DISABLES-SEED-PHRASE-GATE`: что разрешено делать с
     * показом BIP39-мнемоники прямо сейчас.
     *
     * Гейт мнемоники читал [isEnabled], а «Забыли PIN?» ровно этот флаг и
     * снимал — один тап на экране-замке выдавал мастер-секрет identity. Флаг
     * [KEY_PIN_LOST] переживает [forgotPinReset] и держит гейт закрытым.
     */
    fun secretAccess(): SecretAccess = when {
        isEnabled() -> SecretAccess.GATED
        store.bool(KEY_PIN_LOST) -> SecretAccess.DENIED
        else -> SecretAccess.OPEN
    }

    /** Состояния гейта секретов (мнемоника). См. [secretAccess]. */
    enum class SecretAccess {
        /** Замка нет и не было сброшен — показываем сразу. */
        OPEN,

        /** Замок включён — спрашиваем PIN/биометрию свежей проверкой. */
        GATED,

        /**
         * PIN сброшен эскейпом «Забыли PIN?» — владение не доказано ничем.
         * Состояние **невозвратное**: новый PIN его не снимает, иначе
         * атакующему хватило бы «Забыли PIN?» → задать 0000 → показать фразу.
         * Цена названа явно: у пользователя фраза уже записана (об этом
         * предупреждает сам экран), а второго доказательства владения на
         * устройстве нет.
         */
        DENIED,
    }

    /**
     * Установить PIN и атомарно включить замок. `require` дублирует
     * политику [AppLockCrypto.isValidPin] на границе vault'а (не
     * полагаемся, что caller провалидировал). Сбрасывает счётчик
     * неудачных попыток (новый PIN = новая история).
     */
    fun setPin(pin: String) {
        require(AppLockCrypto.isValidPin(pin)) { "PIN policy violation" }
        val blob = sealer.seal(AppLockCrypto.makeCredential(pin))
        store.write(
            strings = mapOf(KEY_CRED to blob),
            bools = mapOf(KEY_ENABLED to true),
            ints = mapOf(KEY_FAILED to 0),
        )
    }

    /**
     * Проверить PIN с persistent-throttle (BUG-NEW-5).
     *
     * Порядок ОСОЗНАННО (advisor): `increment+commit → sleep →
     * hash+compare → reset-on-success`. Если бы инкрементировали ПОСЛЕ
     * sleep'а, атакующий с ADB-доступом мог бы делать `am force-stop`
     * во время задержки и счётчик никогда бы не рос — экспонента
     * никогда бы не включалась. С нашим порядком: force-stop во
     * время sleep'а оставляет счётчик увеличенным, следующая попытка
     * получает бо́льшую задержку.
     *
     * Нет credential'а / битый blob → `false` БЕЗ инкремента (это не
     * «неверный PIN», а отсутствие конфигурации).
     */
    suspend fun verify(pin: String): Boolean {
        val blob = store.string(KEY_CRED) ?: return false
        val cred = sealer.unseal(blob) ?: return false
        val prior = store.int(KEY_FAILED)
        // 1) Инкрементируем СНАЧАЛА (закрываем ADB-loop bypass).
        store.write(ints = mapOf(KEY_FAILED to prior + 1))
        // 2) Спим по кривой ОТ prior (на самой первой попытке — 0).
        sleeper(AppLockCrypto.throttleDelayMs(prior))
        // 3) Проверяем; на успехе сбрасываем счётчик одним commit'ом.
        // TASK-190: PBKDF2 (100k iterations) off the caller's dispatcher —
        // every caller is a UI coroutine on the main thread.
        val ok = withContext(Dispatchers.Default) { AppLockCrypto.verifyPin(pin, cred) }
        if (ok) {
            store.write(ints = mapOf(KEY_FAILED to 0))
        }
        return ok
    }

    /**
     * Turn biometric unlock on — only with a PIN set and proven by [pin]
     * (TASK-210): biometrics is a second way through the gate, and adding
     * one must cost the same proof as removing the gate. `false` = wrong PIN
     * or no PIN, nothing changed.
     */
    suspend fun enableBiometric(pin: String): Boolean {
        if (!isEnabled() || !verify(pin)) return false
        store.write(bools = mapOf(KEY_BIO to true))
        return true
    }

    /** Turn biometric unlock off. Narrows access, so no proof is asked. */
    fun disableBiometric() {
        store.write(bools = mapOf(KEY_BIO to false))
    }

    /**
     * Полностью отключить замок: атомарно стереть credential + флаги +
     * счётчик неудачных попыток (PIN ушёл — счётчик dead state).
     *
     * TASK-210: only with the current [pin]. Being inside Settings proves
     * nothing — an unlocked phone in someone else's hands is there too, and
     * a disabled lock opens the mnemonic ([secretAccess] = OPEN). `false` =
     * wrong PIN, nothing changed. Путь «Забыли PIN?» — [forgotPinReset],
     * и он отдельный именно потому, что там владение НЕ доказано.
     */
    suspend fun disable(pin: String): Boolean {
        if (!verify(pin)) return false
        store.write(
            strings = mapOf(KEY_CRED to null),
            bools = mapOf(KEY_ENABLED to false, KEY_BIO to false),
            ints = mapOf(KEY_FAILED to 0),
        )
        return true
    }

    /**
     * `APPLOCK-FORGOT-PIN-DISABLES-SEED-PHRASE-GATE`: эскейп «Забыли PIN?».
     * Снимает замок ровно как [disable] и **тем же одним** write'ом ставит
     * [KEY_PIN_LOST] — метку «замок сняли, владения не доказав».
     *
     * Метку читает [secretAccess]: показ мнемоники после такого сброса
     * закрыт навсегда. Без неё композиция двух гейтов давала обход
     * авторизации: тап «Забыли PIN?» → соседний экран → BIP39-мнемоника
     * (= мастер-секрет identity и ключ к backup-архиву).
     */
    fun forgotPinReset() {
        store.write(
            strings = mapOf(KEY_CRED to null),
            bools = mapOf(KEY_ENABLED to false, KEY_BIO to false, KEY_PIN_LOST to true),
            ints = mapOf(KEY_FAILED to 0),
        )
    }

    companion object {
        const val KEY_ENABLED = "applock_enabled"
        const val KEY_CRED = "applock_cred_sealed"
        const val KEY_BIO = "applock_biometric"
        const val KEY_FAILED = "min_applock_failed_attempts"

        /** Переживает [forgotPinReset]: «PIN сброшен без доказательства владения». */
        const val KEY_PIN_LOST = "applock_pin_lost"

        /**
         * Боевой [LockStore] поверх [SharedPreferences] (атомарный edit).
         * META-1: keys in [MinApp.SEALED_PREF_KEYS] are sealed by
         * [SealingLockStore]; the app-lock keys pass through unchanged.
         */
        fun sharedStore(prefs: SharedPreferences): LockStore =
            SealingLockStore(rawStore(prefs), PrefSealer, MinApp.SEALED_PREF_KEYS)

        private fun rawStore(prefs: SharedPreferences): LockStore = object : LockStore {
            override fun string(key: String): String? = prefs.getString(key, null)
            override fun bool(key: String): Boolean = prefs.getBoolean(key, false)
            override fun int(key: String): Int = prefs.getInt(key, 0)
            // ApplySharedPref: `.commit()` ОСОЗНАННО (см. ниже —
            // security-critical atomic write durable к kill). BUG-NEW-5:
            // failed-attempts увеличивается на ГОРЯЧЕМ пути verify(),
            // поэтому теперь commit() вызывается на каждой попытке —
            // это намеренно: только sync-write закрывает ADB-loop bypass
            // (apply()-async можно было бы прервать `am force-stop` до
            // фактической записи на диск). Стоимость 1 fsync на ввод PIN
            // приемлема (это редкое user-действие, не loop).
            @SuppressLint("ApplySharedPref")
            override fun write(
                strings: Map<String, String?>,
                bools: Map<String, Boolean>,
                ints: Map<String, Int>,
            ) {
                val e = prefs.edit()
                strings.forEach { (k, v) -> if (v == null) e.remove(k) else e.putString(k, v) }
                bools.forEach { (k, v) -> e.putBoolean(k, v) }
                ints.forEach { (k, v) -> e.putInt(k, v) }
                // commit() (sync), НЕ apply(): security-critical
                // atomic-enable + persistent failed-attempts. apply()
                // планирует запись async — kill между schedule и flush
                // мог бы оставить enabled-без-PIN или потерять
                // failed-attempts increment (ADB-loop bypass).
                e.commit()
            }
        }

        /** Боевой vault поверх `MinApp.prefs` + Keystore-sealer. */
        fun real(prefs: SharedPreferences): AppLockVault =
            AppLockVault(sharedStore(prefs), AppLockSealer)
    }
}
