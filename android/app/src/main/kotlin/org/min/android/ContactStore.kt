// SPDX-License-Identifier: Apache-2.0
package org.min.android

/**
 * Минимальный key-value backing для [ContactStore]. App-реализация —
 * поверх `SharedPreferences`; тест — in-memory. Изоляция ради plain-JVM
 * unit-теста (как [ContactHash]/[ConnStatus]).
 */
interface ContactPrefs {
    fun getString(key: String): String?
    fun putString(key: String, value: String)
    fun remove(key: String)
}

/**
 * Персистентная адресная книга: alias (человеческое имя) по LXMF
 * dest-hash. Имя — **device-local UI-метка** (не сетевой артефакт;
 * advisor) — переживает рестарт, чтобы чаты не показывались hex-
 * заглушкой. Пустое/`null` имя удаляет запись.
 */
class ContactStore(private val prefs: ContactPrefs) {

    private fun key(hash: String) = "contact.$hash"
    private fun cachedNameKey(hash: String) = "contact.$hash.cached_name"
    private fun verifiedKey(hash: String) = "contact.$hash.verified"
    private fun ttlKey(hash: String) = "contact.$hash.ttl_s"
    private fun mutedKey(hash: String) = "contact.$hash.muted"
    private fun blockedKey(hash: String) = "contact.$hash.blocked"
    private fun nossKey(hash: String) = "contact.$hash.noss"
    private fun nofwdKey(hash: String) = "contact.$hash.nofwd"
    private fun avatarKey(hash: String) = "contact.$hash.avatar_webp"
    private fun cachedStatusKey(hash: String) = "contact.$hash.cached_status"
    private fun unverifiedAckKey(hash: String) = "contact.$hash.unverified_ack"

    /** Сохранённый alias, либо `null` если не задан. */
    fun nameFor(hash: String): String? = prefs.getString(key(hash))

    /**
     * FT-net3 bug-3a: последнее имя пира из его announce (`app_data`).
     * Отдельно от user-alias [nameFor] — это сетевой артефакт, не ручная
     * метка. Используется как fallback в `nameFor`, чтобы после рестарта
     * чат не показывался hex-заглушкой до прихода нового announce (volatile
     * `nearbyMap` пуст на старте). Sealed at-rest (SEC-1c).
     */
    fun cachedName(hash: String): String? = prefs.getString(cachedNameKey(hash))

    /**
     * Сохранить/очистить cached announce-имя (blank/null — удалить).
     *
     * `ANNOUNCE-DRIVEN-KEYSTORE-WRITE-ON-MAIN`: запись была безусловной, а
     * зовётся она из редьюсера на **каждый** входящий announce, темп которых
     * задаёт сеть. Каждая — это GCM-seal под Keystore-ключом плюс коммит
     * prefs, и почти всегда тем же значением. Сравнение перед записью снимает
     * темп; сама запись остаётся ровно там, где значение действительно
     * поменялось.
     */
    fun setCachedName(hash: String, name: String?) {
        setIfChanged(cachedNameKey(hash), name?.trim())
    }

    /**
     * MSGR-PROFILE: последний статус пира из его announce (`app_data`
     * profile-v1 `status_text`). Как [cachedName] — сетевой артефакт (не
     * ручная метка), sealed at-rest (SEC-1c). `null` если пир не задал
     * статус или прислал legacy plain-name announce.
     */
    fun cachedStatus(hash: String): String? = prefs.getString(cachedStatusKey(hash))

    /**
     * Сохранить/очистить cached announce-статус (blank/null — удалить).
     * Сравнение перед записью — см. [setCachedName].
     */
    fun setCachedStatus(hash: String, status: String?) {
        setIfChanged(cachedStatusKey(hash), status?.trim())
    }

    /**
     * Записать значение, только если оно отличается от лежащего.
     *
     * Чтение стоит один unseal, запись — seal плюс коммит; на пути, который
     * дёргает сеть, разница между «всегда две записи» и «обычно два чтения»
     * и есть лечение `ANNOUNCE-DRIVEN-KEYSTORE-WRITE-ON-MAIN`.
     */
    private fun setIfChanged(key: String, value: String?) {
        val current = prefs.getString(key)
        if (value.isNullOrEmpty()) {
            if (current != null) prefs.remove(key)
        } else if (current != value) {
            prefs.putString(key, value)
        }
    }

    /**
     * SEC-15 TOFU: подтвердил ли пользователь отправку ЭТОМУ (пока
     * неверифицированному) контакту. `true` после «Отправить всё равно» в
     * подтверждающем диалоге — чтобы не переспрашивать на каждое сообщение.
     * Привязан к **dest-hash**; QR-верификация делает флаг неактуальным
     * (verified-контакт диалог не показывает). Sealed at-rest (SEC-1c).
     */
    fun unverifiedAck(hash: String): Boolean = prefs.getString(unverifiedAckKey(hash)) == "1"

    /** Пометить/снять ack отправки неверифицированному контакту. */
    fun setUnverifiedAck(hash: String, ack: Boolean) {
        if (ack) {
            prefs.putString(unverifiedAckKey(hash), "1")
        } else {
            prefs.remove(unverifiedAckKey(hash))
        }
    }

    /** Задать/обновить alias. `null`/blank (после trim) — удалить запись. */
    fun setName(hash: String, name: String?) {
        val trimmed = name?.trim()
        if (trimmed.isNullOrEmpty()) {
            prefs.remove(key(hash))
        } else {
            prefs.putString(key(hash), trimmed)
        }
    }

    /**
     * MSGR-VERIFY: подтверждена ли идентичность контакта out-of-band
     * (сверка safety-number / личный QR-скан). Флаг привязан к
     * **dest-hash**, не к имени: ротация identity = другой dest-hash =
     * заново `false` (нельзя унаследовать доверие на сменённый ключ).
     * Независим от lifecycle имени — dest-hash криптографически коммитит
     * pubkey, удаление UI-метки крипто-факт не меняет.
     */
    fun isVerified(hash: String): Boolean = prefs.getString(verifiedKey(hash)) == "1"

    /** Пометить/снять verified для dest-hash. Хранится sealed (SEC-1c). */
    fun setVerified(hash: String, verified: Boolean) {
        if (verified) {
            prefs.putString(verifiedKey(hash), "1")
        } else {
            prefs.remove(verifiedKey(hash))
        }
    }

    /**
     * MSGR-EPHEMERAL E1b: per-chat TTL «исчезающих» сообщений в секундах,
     * либо `null` если выключено. Привязан к **dest-hash** (как verified):
     * ротация identity = другой dest-hash = заново выкл. Битое/непол.
     * значение → `null` (guard, без исключения). Хранится sealed at-rest
     * (SEC-1c) — backing prefs обёрнут [SealingContactPrefs] в NodeViewModel.
     */
    fun ttlSeconds(hash: String): Int? =
        prefs.getString(ttlKey(hash))?.toIntOrNull()?.takeIf { it > 0 }

    /** Задать TTL (сек) для dest-hash. `null`/≤0 — выключить (удалить ключ). */
    fun setTtlSeconds(hash: String, secs: Int?) {
        if (secs != null && secs > 0) {
            prefs.putString(ttlKey(hash), secs.toString())
        } else {
            prefs.remove(ttlKey(hash))
        }
    }

    /**
     * MSGR-BLOCK (mute-only): заглушены ли уведомления о пропущенных
     * сообщениях от dest-hash. Привязан к **dest-hash** (как verified):
     * ротация identity = другой dest-hash = заново НЕ заглушено.
     * Сообщения по-прежнему принимаются (mute ≠ block) — гасится лишь
     * missed-нотификация ([MinService.onInboundLxmf]). Sealed at-rest
     * (SEC-1c) — backing prefs обёрнут [SealingContactPrefs] в NodeViewModel.
     */
    fun isMuted(hash: String): Boolean = prefs.getString(mutedKey(hash)) == "1"

    /** Пометить/снять mute для dest-hash. Хранится sealed (SEC-1c). */
    fun setMuted(hash: String, muted: Boolean) {
        if (muted) {
            prefs.putString(mutedKey(hash), "1")
        } else {
            prefs.remove(mutedKey(hash))
        }
    }

    /**
     * MSGR-BLOCK (полный block, vs mute-only): входящие сообщения от
     * этого dest-hash скрываются из UI-чатов (не показываются в
     * `chats`/`messages`). Decrypt всё ещё происходит (нужен для PROOF/
     * стабильности транспорта; mesh-протокол НЕ обходится), но Bubble
     * не появляется и preview не обновляется. Привязан к **dest-hash**:
     * ротация identity = другой dest-hash = заново НЕ заблокирован
     * (нельзя унаследовать блок на сменённый ключ, как verified).
     * Sealed at-rest (SEC-1c) — backing prefs обёрнут [SealingContactPrefs].
     * Mute (≠ block): `isMuted` гасит только notif при пропуске; block
     * скрывает чат полностью.
     */
    fun isBlocked(hash: String): Boolean = prefs.getString(blockedKey(hash)) == "1"

    /** Пометить/снять block для dest-hash. Хранится sealed (SEC-1c). */
    fun setBlocked(hash: String, blocked: Boolean) {
        if (blocked) {
            prefs.putString(blockedKey(hash), "1")
        } else {
            prefs.remove(blockedKey(hash))
        }
    }

    /**
     * SCRSEC-2 A: попросил ли ЭТОТ собеседник (по своему тоглу A) не делать
     * скриншоты нашего чата (`min:noss`). Привязан к **dest-hash** (как
     * verified/muted): ротация identity = другой dest-hash = заново НЕ просил.
     * При `true` UI ставит FLAG_SECURE на экран чата с этим пиром. Sealed
     * at-rest (SEC-1c) — backing prefs обёрнут [SealingContactPrefs].
     */
    fun peerNoScreenshot(hash: String): Boolean = prefs.getString(nossKey(hash)) == "1"

    /**
     * FWD-POLICY (единица 15): попросил ли ЭТОТ собеседник не выносить его
     * сообщения из чата (`min:nofwd`, тот же пакет политики, что `noss`).
     * При `true` UI прячет действия, копирующие его сообщение наружу
     * (сегодня — «Сохранить в избранное»). Привязано к dest-hash, как всё
     * остальное; sealed at-rest (SEC-1c).
     */
    fun peerNoForward(hash: String): Boolean = prefs.getString(nofwdKey(hash)) == "1"

    /**
     * MSGR-PROFILE (единица 16): микро-аватар собеседника (WebP-байты из
     * `min:avatar`). Привязан к dest-hash, как всё остальное; sealed at-rest
     * (SEC-1c). Битая base64 читается как «фото нет» — не роняем список.
     */
    fun peerAvatar(hash: String): ByteArray? {
        val raw = prefs.getString(avatarKey(hash)) ?: return null
        return runCatching { java.util.Base64.getDecoder().decode(raw) }.getOrNull()
    }

    /** Сохранить/снять аватар пира (из `AvatarReceived`). */
    fun setPeerAvatar(hash: String, bytes: ByteArray?) {
        if (bytes == null || bytes.isEmpty()) {
            prefs.remove(avatarKey(hash))
        } else {
            prefs.putString(avatarKey(hash), java.util.Base64.getEncoder().encodeToString(bytes))
        }
    }

    /** Сохранить/снять nofwd-политику пира (из `ScreenPolicyReceived`). */
    fun setPeerNoForward(hash: String, noForward: Boolean) {
        if (noForward) {
            prefs.putString(nofwdKey(hash), "1")
        } else {
            prefs.remove(nofwdKey(hash))
        }
    }

    /** Сохранить/снять noss-политику пира (из `ScreenPolicyReceived`). */
    fun setPeerNoScreenshot(hash: String, noScreenshot: Boolean) {
        if (noScreenshot) {
            prefs.putString(nossKey(hash), "1")
        } else {
            prefs.remove(nossKey(hash))
        }
    }

    /**
     * UX-D-slice3: полностью забыть контакт — снести ВСЕ device-local
     * метки по dest-hash (alias/cached-name/verified/ttl/mute/block/noss).
     * Парный к Rust `NodeApi.forget_contact` (тот чистит inbox/outbox/
     * known_destinations/path_table/ratchet); здесь — Android-сторона.
     * Idempotent: отсутствующие ключи `remove`-ятся без ошибки.
     */
    fun forget(hash: String) {
        prefs.remove(key(hash))
        prefs.remove(cachedNameKey(hash))
        prefs.remove(verifiedKey(hash))
        prefs.remove(ttlKey(hash))
        prefs.remove(mutedKey(hash))
        prefs.remove(blockedKey(hash))
        prefs.remove(nossKey(hash))
        prefs.remove(nofwdKey(hash))
        prefs.remove(avatarKey(hash))
        prefs.remove(cachedStatusKey(hash))
        prefs.remove(unverifiedAckKey(hash))
    }
}
