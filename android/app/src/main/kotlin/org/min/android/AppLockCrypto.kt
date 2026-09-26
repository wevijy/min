// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/**
 * MSGR-APPLOCK A1 — крипто-ядро app-lock'а. Чистые функции, БЕЗ
 * Android Keystore (sealing = A2 [AppLockVault]) и БЕЗ UI — полностью
 * plain-JVM unit-тестируемо.
 *
 * Модель угроз: app-lock = deterrent против физического доступа к
 * РАЗблокированному устройству, поверх SEC-1 (at-rest-шифрование =
 * задача SEC-1, НЕ app-lock'а). PIN низкоэнтропийный (4–12 цифр) ⇒
 * хеш = **PBKDF2WithHmacSHA256, iters=100k** (defense-in-depth если
 * sealed-blob когда-нибудь утечёт; индустриальный стандарт для
 * low-entropy секретов), сам blob дополнительно Keystore-sealed в A2.
 * Сравнение — **константно-временное** ([MessageDigest.isEqual]).
 */
object AppLockCrypto {
    private const val PBKDF2_ALGO = "PBKDF2WithHmacSHA256"
    private const val PBKDF2_ITERATIONS = 100_000
    private const val HASH_BITS = 256
    private const val HASH_LEN = HASH_BITS / 8 // 32
    private const val SALT_LEN = 16

    /** Минимальная/максимальная длина PIN. 4 = UX-минимум (numpad), */
    /** 12 = верхняя граница для security-conscious пользователя. */
    private const val PIN_MIN = 4
    private const val PIN_MAX = 12

    private val rng = SecureRandom()

    /** PIN валиден = только ASCII-цифры, длина [PIN_MIN]..[PIN_MAX]. */
    fun isValidPin(pin: String): Boolean =
        pin.length in PIN_MIN..PIN_MAX && pin.all { it in '0'..'9' }

    /** Свежая криптослучайная соль ([SALT_LEN] байт). */
    fun newSalt(): ByteArray = ByteArray(SALT_LEN).also { rng.nextBytes(it) }

    /**
     * PBKDF2-хеш PIN'а с солью. `pin.toCharArray()` (не `String`) —
     * `PBEKeySpec` зануляет переданный массив через `clearPassword()`,
     * минимизируя время жизни секрета в куче.
     */
    fun hashPin(pin: String, salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(pin.toCharArray(), salt, PBKDF2_ITERATIONS, HASH_BITS)
        return try {
            SecretKeyFactory.getInstance(PBKDF2_ALGO).generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }

    /**
     * Проверить PIN против `salt ‖ hash`-credential'а. Сравнение
     * константно-временное ([MessageDigest.isEqual]) — без утечки по
     * времени о количестве совпавших байт.
     */
    fun verifyPin(pin: String, credential: ByteArray): Boolean {
        val unpacked = unpack(credential) ?: return false
        val (salt, expected) = unpacked
        return MessageDigest.isEqual(hashPin(pin, salt), expected)
    }

    /** Упаковать `salt(16) ‖ hash(32)` в один blob (для seal'а в A2). */
    fun pack(salt: ByteArray, hash: ByteArray): ByteArray = salt + hash

    /** Распаковать credential. `null` = битая длина (порча/подмена). */
    fun unpack(credential: ByteArray): Pair<ByteArray, ByteArray>? {
        if (credential.size != SALT_LEN + HASH_LEN) return null
        return credential.copyOfRange(0, SALT_LEN) to
            credential.copyOfRange(SALT_LEN, SALT_LEN + HASH_LEN)
    }

    /** Создать credential для нового PIN (свежая соль + хеш, упаковано). */
    fun makeCredential(pin: String): ByteArray {
        val salt = newSalt()
        return pack(salt, hashPin(pin, salt))
    }

    /**
     * Задержка lockout'а перед следующей попыткой после
     * `failedAttempts` подряд неверных вводов. Exp-backoff с
     * потолком: 0→0, 1→1s, 2→5s, 3→30s, ≥4→60s.
     *
     * Tradeoff (security↔UX): агрессивный lockout сильнее тормозит
     * перебор 10^4 комбинаций, но штрафует fat-finger. Кривая
     * щадит 1–2 промаха (типовая опечатка), резко растёт с 3-го.
     *
     * Счётчик persistent (BUG-NEW-5): хранится в [SharedPreferences]
     * и инкрементируется ДО самой проверки PIN'а (на verify-стороне
     * в [AppLockVault.verify]). Это закрывает ADB-loop bypass — атакующий
     * с `am force-stop` + re-spawn не может сбросить счётчик: значение
     * закоммичено sync'но до того, как process успеет упасть.
     */
    fun throttleDelayMs(failedAttempts: Int): Long = when {
        failedAttempts <= 0 -> 0L
        failedAttempts == 1 -> 1_000L
        failedAttempts == 2 -> 5_000L
        failedAttempts == 3 -> 30_000L
        else -> 60_000L
    }
}
