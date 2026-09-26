// SPDX-License-Identifier: Apache-2.0
package org.min.android

import android.graphics.Bitmap
import android.graphics.Canvas
import timber.log.Timber
import java.io.ByteArrayOutputStream

/**
 * MSGR-PROFILE (единица 16): сжать выбранное фото в микро-аватар, который
 * влезает в ОДИН opportunistic-пакет.
 *
 * Потолок приходит из Rust (`NodeApi.avatarMaxBytes()` → `min_lxmf::
 * MAX_AVATAR_BYTES`), а не пишется здесь числом: он выведен из геометрии
 * пакета (MTU 500 − шапки − конверт − шапка LXMF), и копия числа на другой
 * стороне FFI разъехалась бы с ним молча.
 *
 * **Формат — PNG, и это замер, а не вкус.** Первая редакция жала в WebP по
 * хостовому замеру (PIL: 16×16 ≈ 74–114 Б). На устройстве оказалось иначе:
 * кодировщик Android держит пол ≈ 570 Б для WebP при любом размере и
 * качестве (16×16 q20 → 566 Б) и ≈ 790 Б для JPEG — то есть под потолок они
 * не пролезают в принципе. PNG на тех же кадрах: 16×16 RGB565 → 193 Б,
 * 32×32 → 309 Б. Отсюда лестница ниже и опаковая RGB_565-копия (без альфы
 * PNG короче на ~15 Б).
 */
private val AVATAR_SIDES = intArrayOf(24, 20, 16, 12)

/**
 * Декодировать байты снимка и сжать в PNG ≤ [capBytes].
 *
 * @return байты аватара либо `null`, если даже 12×12 не влезло (тогда
 *   честнее не показывать фото, чем отправить обрезанную картинку).
 */
fun encodeAvatar(source: ByteArray, capBytes: Int): ByteArray? {
    // `INBOUND-IMAGE-DECODE-NO-PIXEL-CAP`: снимок из галереи бывает на 108 Мп,
    // а нужен кадр 24×24 — декодировать полный лист незачем и опасно.
    val decoded = ImageAttachment.decodeInbound(source) ?: return null
    val square = centerCrop(decoded)
    for (side in AVATAR_SIDES) {
        val scaled = Bitmap.createScaledBitmap(square, side, side, true)
        val opaque = Bitmap.createBitmap(side, side, Bitmap.Config.RGB_565)
        Canvas(opaque).drawBitmap(scaled, 0f, 0f, null)
        val out = ByteArrayOutputStream()
        // PNG игнорирует quality — размером управляет только сторона.
        opaque.compress(Bitmap.CompressFormat.PNG, 100, out)
        val bytes = out.toByteArray()
        // Замер остаётся в проде: кодировщик Android даёт СВОИ размеры (см.
        // докблок), и без этой строки «фото не влезло» неотличимо от «кодек
        // не сработал». Timber, а не android.util.Log — конвенция проекта
        // (lint-правило LogNotTimber).
        Timber.d("avatar png %dx%d -> %d B (cap %d)", side, side, bytes.size, capBytes)
        if (bytes.size <= capBytes) return bytes
    }
    return null
}

/** Квадрат по центру — круглый аватар всё равно обрежет края. */
private fun centerCrop(src: Bitmap): Bitmap {
    val side = minOf(src.width, src.height)
    if (side <= 0) return src
    val x = (src.width - side) / 2
    val y = (src.height - side) / 2
    return Bitmap.createBitmap(src, x, y, side, side)
}
