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
 * SEC-1c: запечатывание чувствительных значений в `min_prefs.xml` at-rest.
 *
 * Threat-model — тот же, что SEC-1 ([IdentityDek]): offline-извлечение
 * диска / forensic-образ / `adb backup` (уже `allowBackup=false`) / чтение
 * `filesDir` другим приложением. SEC-1 запечатывает `<name>.identity`
 * (Tier-1) и тела сообщений (Tier-2); SEC-1c закрывает Tier-3 — **адресную
 * книгу** (`contact.<hash>` → человеческий alias). Это соц-граф: связка
 * dest-hash ↔ имя де-анонимизирует сетевую метадату при offline-доступе.
 *
 * **Scope v1 — адресная книга; META-1 (2026-09-26) добавил скаляры**
 * [MinApp.SEALED_PREF_KEYS]: адреса узлов и имя активной личности. Довод
 * «публичный адрес не секрет» отвергнут решением автора 2026-09-25: на диске
 * он даёт forensic-доступу связку устройство↔узел. Довод «имя личности и так
 * видно в имени файла» устарел с SEC-13 (имена файлов солёные).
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
            // Запечатано (актуальное или битое). unseal→null = corrupt →
            // log+treat-missing (контакт станет hex-заглушкой, книга жива).
            val value = sealer.unseal(raw.removePrefix(PREF_SEAL_SENTINEL))
            opened[key] = raw to value
            return value
        }
        // Legacy plaintext (до SEC-1c): отдать как есть И тут же
        // переписать запечатанным — one-time прозрачная миграция на
        // чтении (как SEC-1 Tier-1 S2). Тихо ломается только этот путь —
        // покрыт явным тестом.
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
 * Боевая [ValueSealer]: AES-256-GCM на hardware-backed Keystore-ключе
 * (TEE/StrongBox). Зеркалит [IdentityDek] (`wrap`/`unwrap`) — отдельный
 * alias ради key-isolation. Доступен только на устройстве (Keystore нет
 * в plain-JVM unit-тесте) → логика верифицируется через [ValueSealer]-шов.
 */
object PrefSealer : ValueSealer {

    private const val MASTER_ALIAS = "min_sec1c_prefs_master"
    private const val GCM_TAG_BITS = 128
    private const val GCM_IV_LEN = 12 // AndroidKeyStore GCM требует ровно 12 байт

    override fun seal(plaintext: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        // ENCRYPT без GCMParameterSpec: с Keystore-ключом ручной IV на
        // encrypt бросает InvalidAlgorithmParameterException — IV отдаёт
        // провайдер (как IdentityDek.wrap).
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
        // Битый/чужой/обрезанный blob: не брикаем книгу — log+null.
        Timber.w(e, "SEC-1c: unseal failed, treating contact as missing")
        null
    }
}
