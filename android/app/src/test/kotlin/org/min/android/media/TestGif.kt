// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import java.io.ByteArrayOutputStream

/**
 * TASK-671: a looping GIF89a of solid frames, one colour per frame, built
 * byte by byte — Android has no GIF encoder, and a fixture file would hide
 * what the test feeds the decoder.
 *
 * The LZW stream sends a clear code before every pixel, so the code table
 * never grows and every code stays 3 bits wide: large, but trivially right.
 */
internal fun loopingGif(width: Int, height: Int, frameColors: List<Int>, delayCs: Int = 10): ByteArray {
    require(frameColors.size in 1..4) { "the colour table holds 4 entries" }
    val out = ByteArrayOutputStream()
    fun u16(v: Int) {
        out.write(v and 0xFF)
        out.write((v shr 8) and 0xFF)
    }
    // "GIF89a"
    out.write(byteArrayOf(0x47, 0x49, 0x46, 0x38, 0x39, 0x61))
    u16(width)
    u16(height)
    // Global colour table present, 8-bit resolution, 2^(1+1) = 4 entries.
    out.write(0xF1)
    out.write(0) // background index
    out.write(0) // aspect
    for (i in 0 until 4) {
        val c = frameColors.getOrElse(i) { 0 }
        out.write((c shr 16) and 0xFF)
        out.write((c shr 8) and 0xFF)
        out.write(c and 0xFF)
    }
    // NETSCAPE2.0 application extension: loop forever.
    out.write(byteArrayOf(0x21, 0xFF.toByte(), 0x0B))
    out.write(byteArrayOf(0x4E, 0x45, 0x54, 0x53, 0x43, 0x41, 0x50, 0x45, 0x32, 0x2E, 0x30))
    out.write(byteArrayOf(0x03, 0x01, 0x00, 0x00, 0x00))
    frameColors.indices.forEach { index ->
        // Graphic control extension: the frame's delay, no transparency.
        out.write(byteArrayOf(0x21, 0xF9.toByte(), 0x04, 0x04))
        u16(delayCs)
        out.write(byteArrayOf(0x00, 0x00))
        // Image descriptor: the whole canvas, no local colour table.
        out.write(0x2C)
        u16(0)
        u16(0)
        u16(width)
        u16(height)
        out.write(0)
        out.write(2) // LZW minimum code size
        writeSubBlocks(out, lzwSolid(index, width * height))
    }
    out.write(0x3B) // trailer
    return out.toByteArray()
}

/** `clear, pixel` for every pixel, then end of information; 3-bit codes, LSB first. */
private fun lzwSolid(colorIndex: Int, pixels: Int): ByteArray {
    val clear = 4
    val end = 5
    val bytes = ByteArrayOutputStream()
    var acc = 0
    var bits = 0
    fun code(c: Int) {
        acc = acc or (c shl bits)
        bits += 3
        while (bits >= 8) {
            bytes.write(acc and 0xFF)
            acc = acc ushr 8
            bits -= 8
        }
    }
    repeat(pixels) {
        code(clear)
        code(colorIndex)
    }
    code(end)
    if (bits > 0) bytes.write(acc and 0xFF)
    return bytes.toByteArray()
}

private fun writeSubBlocks(out: ByteArrayOutputStream, data: ByteArray) {
    var at = 0
    while (at < data.size) {
        val n = minOf(255, data.size - at)
        out.write(n)
        out.write(data, at, n)
        at += n
    }
    out.write(0)
}

/**
 * TASK-671 security review: a GIF whose header names a logical screen of
 * [screenWidth]×[screenHeight] while each of its [frames] frames is 1×1 px —
 * a few bytes that ask the decoder for gigabytes.
 */
internal fun headerBombGif(screenWidth: Int, screenHeight: Int, frames: Int = 2): ByteArray {
    val out = ByteArrayOutputStream()
    fun u16(v: Int) {
        out.write(v and 0xFF)
        out.write((v shr 8) and 0xFF)
    }
    out.write(byteArrayOf(0x47, 0x49, 0x46, 0x38, 0x39, 0x61))
    u16(screenWidth)
    u16(screenHeight)
    out.write(0xF1)
    out.write(0)
    out.write(0)
    for (c in listOf(0xD03030, 0x3050D0, 0x30D050, 0xD0D030)) {
        out.write((c shr 16) and 0xFF)
        out.write((c shr 8) and 0xFF)
        out.write(c and 0xFF)
    }
    out.write(byteArrayOf(0x21, 0xFF.toByte(), 0x0B))
    out.write(byteArrayOf(0x4E, 0x45, 0x54, 0x53, 0x43, 0x41, 0x50, 0x45, 0x32, 0x2E, 0x30))
    out.write(byteArrayOf(0x03, 0x01, 0x00, 0x00, 0x00))
    repeat(frames) { index ->
        out.write(byteArrayOf(0x21, 0xF9.toByte(), 0x04, 0x04))
        u16(10)
        out.write(byteArrayOf(0x00, 0x00))
        out.write(0x2C)
        u16(0)
        u16(0)
        u16(1)
        u16(1)
        out.write(0)
        out.write(2)
        writeSubBlocks(out, lzwSolid(index % 4, 1))
    }
    out.write(0x3B)
    return out.toByteArray()
}
