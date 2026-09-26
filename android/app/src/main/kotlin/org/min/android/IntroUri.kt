// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.net.URI
import java.util.Base64

/**
 * ONBOARD-1: носитель визитки — текстовая ссылка. Формат:
 *
 *     min://intro?c=<визитка в base64url, без паддинга>
 *
 * Четвёртая схема семейства после [ContactUri] (`min://contact`), [InviteUri]
 * (`min://invite`) и [NodeUri] (`min://node`), и написана тем же plain-JVM
 * способом: `java.net.URI` + `java.util.Base64`, а НЕ `android.net.Uri` и НЕ
 * `android.util.Base64` — оба android-класса в юнит-тестах отвечают "stub!".
 *
 * **Зачем она, если QR уже есть.** QR несёт только адрес и имя ([ContactUri]),
 * поэтому «показал QR, ушёл, пишу» срабатывает лишь при живом пире рядом.
 * Визитка везёт ключевой материал целиком, и в QR она не помещается:
 * 7058 Б + до 64 Б имени (`INTRO_CARD_FIXED_LEN`,
 * `crates/min-node/src/pq_bundle_session.rs:622`) против потолка 2953 Б у
 * QR v40 в binary/L. Base64url раздувает это до ~9.5 тыс. символов — много
 * для картинки, нормально для «скопировать и отправить».
 *
 * ⚠️ **Визитку проверяет не этот класс.** Здесь только транспорт: URI → байты
 * и обратно. Магию, версию, длины, обе подписи и то, что адрес пересчитывается
 * из ключей, проверяет `intro_card_import` → `bind_verified_intro_card`
 * (`crates/min-node/src/pq_bundle_session.rs:554`). Продублировать эти
 * константы здесь значило бы завести формату визитки второго владельца,
 * который разойдётся с первым молча.
 *
 * Материал в ссылке публичный — ровно то, что и так уходит announce'ом, —
 * поэтому буфер обмена здесь не то же самое, что фраза восстановления
 * (`KEY-MATERIAL-NOT-ZEROED-ON-KOTLIN-SIDE` про неё, не про это).
 *
 * Невалид (любая часть) ⇒ `null`, без исключения наружу.
 */
object IntroUri {
    private const val SCHEME = "min"
    private const val AUTHORITY = "intro"
    private const val PARAM = "c"

    /**
     * Собрать ссылку из байтов визитки, как их отдал `intro_card_export`.
     *
     * Base64url (RFC 4648 §5) выбран не для красоты: его алфавит
     * `A-Za-z0-9-_` целиком легален в query, поэтому percent-encoding не
     * нужен и ссылка не разбухает второй раз. Паддинг снят — `=` в query
     * читаемо, но лишне.
     */
    fun build(card: ByteArray): String =
        "$SCHEME://$AUTHORITY?$PARAM=" + Base64.getUrlEncoder().withoutPadding().encodeToString(card)

    /**
     * Разобрать ссылку обратно в байты визитки.
     *
     * Повтор ключа отвергается, а не «побеждает первый», как в [ContactUri]:
     * там дубль означал бы спор о безобидной метке, здесь — о самом ключевом
     * материале, и тихо выбирать одну из двух визиток не за что. Зеркалит
     * [NodeUri], где по той же причине отвергается дубль пина.
     */
    fun parse(raw: String): ByteArray? {
        val uri = runCatching { URI(raw.trim()) }.getOrNull() ?: return null
        if (uri.scheme != SCHEME) return null
        if (uri.authority != AUTHORITY) return null
        val query = uri.rawQuery ?: return null

        var value: String? = null
        for (token in query.split("&")) {
            if (token.isEmpty()) continue
            val key = token.substringBefore("=")
            if (key != PARAM) continue
            if (value != null) return null // дубль `c` — отвергаем
            value = token.substringAfter("=", "")
        }
        val encoded = value ?: return null
        if (encoded.isEmpty()) return null

        // getUrlDecoder строг к алфавиту: `+` и `/` из обычного base64 он не
        // примет, и это ровно то, что нужно — чужой формат не должен молча
        // доехать до верификатора.
        val card = runCatching { Base64.getUrlDecoder().decode(encoded) }.getOrNull() ?: return null
        return if (card.isEmpty()) null else card
    }
}
