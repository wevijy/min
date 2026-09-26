// SPDX-License-Identifier: Apache-2.0
package org.min.android

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import timber.log.Timber
import java.io.ByteArrayOutputStream
import kotlin.math.max

/**
 * MEDIA-IMAGE-RECOMPRESS: ужать выбранное фото ДО передачи в FFI.
 *
 * **Зачем.** До этой правки снимок уходил в mesh байт-в-байт таким, каким его
 * записала камера (`ChatScreen.kt`, `readBytes()` без даунскейла и без
 * потолка). Полезная нагрузка одного пакета по Link-пути — 414 байт
 * (`min-packet::LINK_MDU`), поэтому снимок на 4–12 МБ — это 9 700–29 000
 * пакетов. После ужатия ≤ [MAX_EDGE] px — 30–80 КБ, то есть 70–190 пакетов.
 * Два порядка, и всё это на Kotlin: ни Rust, ни формат провода не затронуты.
 *
 * zstd в Resource здесь не помогает вовсе: JPEG уже энтропийно кодирован, и
 * `auto_compress` честно оставит поток сырым.
 *
 * **Формат выбирается замером, а не мнением.** Кодируем и в WebP, и в JPEG,
 * отдаём меньший. Причина — прецедент в этом же дереве: [encodeAvatar]
 * документирует, как хостовый замер обещал WebP 74–114 Б, а кодировщик
 * Android дал пол ≈570 Б, и PNG выиграл. Числа даёт та сторона, где живёт
 * механизм; здесь это телефон, а не отчёт. Лишний кодек стоит десятки
 * миллисекунд один раз на отправку — дешевле, чем ошибиться форматом.
 *
 * **Память.** Снимок на 12 Мп в ARGB_8888 — это ~48 МБ, и декодировать его
 * целиком ради ужатия до 1024 px незачем: [BitmapFactory.Options.inSampleSize]
 * даёт декодеру уменьшить кадр на лету.
 */
object ImageAttachment {

    /** Потолок длинной стороны. Ниже — уже читается как «размыто» на телефоне. */
    const val MAX_EDGE = 1024

    /** Качество для обоих кодеков. 75 — обычная граница, где артефакты не видны. */
    const val QUALITY = 75

    /**
     * Результат ужатия.
     *
     * @param type расширение для LXMF-вложения (`jpg` / `webp`), как его ждёт
     *   `NodeViewModel.send(image = type to bytes)`.
     * @param recompressed `false`, если оригинал оказался меньше и взят он.
     */
    data class Encoded(
        val type: String,
        val bytes: ByteArray,
        val recompressed: Boolean,
    ) {
        // ByteArray в data class ломает equals/hashCode — генерируются по
        // ссылке. Класс сравнивают только тесты, и им нужно по содержимому.
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Encoded) return false
            return type == other.type &&
                recompressed == other.recompressed &&
                bytes.contentEquals(other.bytes)
        }

        override fun hashCode(): Int =
            (type.hashCode() * 31 + recompressed.hashCode()) * 31 + bytes.contentHashCode()
    }

    /**
     * Ужать снимок. `null` — байты не декодируются как изображение (тогда
     * честнее не отправлять ничего, чем отправить мусор).
     *
     * Оригинал возвращается как есть, если он уже меньше ужатого: делать
     * картинку больше «ради единообразия» — чистая потеря эфира.
     */
    fun recompress(source: ByteArray): Encoded? {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(source, 0, source.size, bounds)
        val srcW = bounds.outWidth
        val srcH = bounds.outHeight
        if (srcW <= 0 || srcH <= 0) return null

        val opts = BitmapFactory.Options().apply {
            inSampleSize = sampleSizeFor(srcW, srcH, MAX_EDGE)
        }
        val decoded = BitmapFactory.decodeByteArray(source, 0, source.size, opts) ?: return null

        // inSampleSize кратен степени двойки, поэтому после него кадр всё ещё
        // может быть больше потолка — доводим точным масштабированием.
        val scaled = scaleToFit(decoded, MAX_EDGE)

        val webp = encode(scaled, webpFormat(), QUALITY)
        val jpeg = encode(scaled, Bitmap.CompressFormat.JPEG, QUALITY)
        if (scaled !== decoded) scaled.recycle()
        decoded.recycle()

        val best = listOfNotNull(
            webp?.let { "webp" to it },
            jpeg?.let { "jpg" to it },
        ).minByOrNull { it.second.size } ?: return null

        // Замер остаётся в проде: без него «фото ужалось плохо» неотличимо от
        // «кодек не сработал», а числа Android даёт свои (см. докблок).
        Timber.d(
            "image %dx%d %d B -> %s %d B (webp %s, jpeg %s)",
            srcW, srcH, source.size, best.first, best.second.size,
            webp?.size?.toString() ?: "n/a",
            jpeg?.size?.toString() ?: "n/a",
        )

        return if (best.second.size >= source.size) {
            Encoded(typeOf(source), source, recompressed = false)
        } else {
            Encoded(best.first, best.second, recompressed = true)
        }
    }

    /**
     * `INBOUND-IMAGE-DECODE-NO-PIXEL-CAP`: потолок длинной стороны для
     * **недоверенного** входящего изображения (аватар пира, картинка в пузыре).
     *
     * Потолок на проводе байтовый (`MAX_AVATAR_BYTES = 208`), а аллокация
     * декодера считается от чисел в ЗАГОЛОВКЕ: 208 байт крафченого PNG
     * объявляют сколько угодно пикселей. 1024 px по длинной стороне — это
     * ≤ 4 МиБ в ARGB_8888, при том что показывается такая картинка в 240 dp.
     */
    const val MAX_INBOUND_EDGE = 1024

    /**
     * Степень двойки, ГАРАНТИРУЮЩАЯ кадр не длиннее [maxEdge].
     *
     * Отличается от [sampleSizeFor] намеренно и в другую сторону: тот
     * останавливается, пока кадр ещё НЕ меньше потолка (исходящий путь ужимает
     * дальше точным масштабированием и бережёт качество), здесь же нужна
     * верхняя граница аллокации — доводить нечем и незачем.
     */
    internal fun inboundSampleSize(width: Int, height: Int, maxEdge: Int): Int {
        require(maxEdge > 0) { "maxEdge must be positive" }
        val edge = max(width, height)
        var sample = 1
        while (edge / sample > maxEdge) sample *= 2
        return sample
    }

    /**
     * Декодировать недоверенные байты с потолком по пикселям. `null` — байты
     * не читаются как изображение.
     *
     * Прежде оба входящих сайта звали `decodeByteArray(bytes, 0, bytes.size)`
     * **без `Options`**, то есть аллоцировали ровно столько, сколько попросил
     * заголовок. Исходящий путь в этом же файле давно делал правильно
     * (`inJustDecodeBounds` → `inSampleSize`) — асимметрия и была находкой.
     */
    fun decodeInbound(bytes: ByteArray, maxEdge: Int = MAX_INBOUND_EDGE): Bitmap? {
        if (bytes.isEmpty()) return null
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
        val opts = BitmapFactory.Options().apply {
            inSampleSize = inboundSampleSize(bounds.outWidth, bounds.outHeight, maxEdge)
        }
        return BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)
    }

    /** Наибольшая степень двойки, после которой кадр ещё не меньше потолка. */
    internal fun sampleSizeFor(width: Int, height: Int, maxEdge: Int): Int {
        var sample = 1
        var edge = max(width, height)
        while (edge / 2 >= maxEdge) {
            edge /= 2
            sample *= 2
        }
        return sample
    }

    private fun scaleToFit(src: Bitmap, maxEdge: Int): Bitmap {
        val edge = max(src.width, src.height)
        if (edge <= maxEdge) return src
        val ratio = maxEdge.toDouble() / edge
        val w = (src.width * ratio).toInt().coerceAtLeast(1)
        val h = (src.height * ratio).toInt().coerceAtLeast(1)
        return Bitmap.createScaledBitmap(src, w, h, true)
    }

    private fun encode(bmp: Bitmap, format: Bitmap.CompressFormat, quality: Int): ByteArray? {
        val out = ByteArrayOutputStream()
        return if (bmp.compress(format, quality, out)) out.toByteArray() else null
    }

    /**
     * WEBP_LOSSY появился в API 30, а `WEBP` объявлен deprecated там же.
     * minSdk = 29, поэтому на 29 берём старую константу, с 30 — новую.
     */
    @Suppress("DEPRECATION")
    private fun webpFormat(): Bitmap.CompressFormat =
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.R) {
            Bitmap.CompressFormat.WEBP_LOSSY
        } else {
            Bitmap.CompressFormat.WEBP
        }

    /** Расширение исходника по сигнатуре — нужно, когда отдаём оригинал. */
    internal fun typeOf(bytes: ByteArray): String = when {
        bytes.size >= 8 && bytes[0] == 0x89.toByte() && bytes[1] == 'P'.code.toByte() -> "png"
        bytes.size >= 12 && bytes[8] == 'W'.code.toByte() && bytes[9] == 'E'.code.toByte() -> "webp"
        else -> "jpg"
    }
}
