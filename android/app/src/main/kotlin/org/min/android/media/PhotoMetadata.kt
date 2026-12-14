// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.annotation.SuppressLint
import android.media.ExifInterface
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.zip.CRC32

/**
 * TASK-715 (decision 2026-12-14): a photo leaves without its metadata,
 * when the person asks — the "Remove metadata" switch at the original and
 * the privacy setting for "File". Gone: Exif whole (the place, the camera
 * and its serial number, the time, the author, the thumbnail), XMP, IPTC,
 * comments, text chunks. Kept, because the picture is wrong without them:
 * the orientation (Exif tag 0x0112, 2..8, as a one-entry Exif), the colour
 * profile (ICC), and what a motion photo's video and an Ultra HDR gain map
 * are held by (MPF, the XMP `Container`/`GCamera:MicroVideo*`/`hdrgm`
 * properties, [XmpLocation.keepStructure]). The image data is not decoded
 * or encoded.
 *
 * - JPEG: [PhotoLocation.clean] with `allMetadata`, every edit in place
 *   (no offset moves, so MPF and the clip's length stay valid);
 * - PNG and WebP: rebuilt from the chunks kept, lossless ([cleanPng],
 *   [cleanWebp]);
 * - HEIC/HEIF/AVIF: blanked in place, same length ([HeifMetadata]): the
 *   `iloc` offsets stay valid, the way Android itself blanks the GPS.
 *
 * Fail closed: what does not read, and a result in which the platform's
 * ExifInterface still reads a location, a camera, a time or an author, is
 * [PhotoLocation.Clean.Refused]; the source is never handed back as is.
 */
object PhotoMetadata {
    /** The formats this cleans, told by their first bytes ([HEAD] of them). */
    enum class Format { JPEG, PNG, WEBP, HEIF }

    /** How many first bytes [formatOf] reads: room for a HEIF `ftyp` with its compatible brands. */
    const val HEAD = 64

    private val PNG_SIGNATURE = byteArrayOf(0x89.toByte(), 'P'.code.toByte(), 'N'.code.toByte(), 'G'.code.toByte(), 0x0D, 0x0A, 0x1A, 0x0A)

    /** Brands of the HEIF family this reads (ISO/IEC 23008-12, MIAF, AVIF). */
    internal val HEIF_BRANDS = setOf("mif1", "mif2", "heic", "heix", "heim", "heis", "avif", "miaf")

    private const val RIFF_HEAD = 12
    private const val FTYP_MIN = 16

    /**
     * The format of a file whose first bytes are [head]; `null` when it is
     * none of these. A HEIF is told by any of its brands, major or
     * compatible ([isHeif], as [HeifMetadata] reads it — review of
     * `1883bbff`); an `ftyp` that does not fit in [head] or does not read is
     * taken for a HEIF, so the strict reader decides and refuses what it is
     * not (fail closed: never sent as picked unread).
     */
    fun formatOf(head: ByteArray): Format? = when {
        head.size >= 3 && u8(head, 0) == 0xFF && u8(head, 1) == 0xD8 && u8(head, 2) == 0xFF -> Format.JPEG
        head.size >= PNG_SIGNATURE.size && PNG_SIGNATURE.indices.all { head[it] == PNG_SIGNATURE[it] } -> Format.PNG
        head.size >= RIFF_HEAD && ascii(head, 0, 4) == "RIFF" && ascii(head, 8, 4) == "WEBP" -> Format.WEBP
        head.size >= RIFF_HEAD && ascii(head, 4, 4) == "ftyp" -> {
            val size = u32be(head, 0)
            when {
                size < FTYP_MIN || size > head.size -> Format.HEIF
                isHeif(head, 8, size.toInt()) -> Format.HEIF
                else -> null
            }
        }
        else -> null
    }

    /** Whether the `ftyp` body in [b] from [body] to [end] names a HEIF brand, major or compatible. */
    internal fun isHeif(b: ByteArray, body: Int, end: Int): Boolean =
        (body until end step 4).filter { it + 4 <= end }
            .map { ascii(b, it, 4) }
            .filterIndexed { i, _ -> i != 1 } // the minor version is not a brand
            .any { it in HEIF_BRANDS }

    /** [source] without its metadata, or why not. */
    fun clean(source: ByteArray): PhotoLocation.Clean = when (formatOf(source)) {
        Format.JPEG -> PhotoLocation.clean(source, allMetadata = true)
        Format.PNG -> checked(cleanPng(source))
        Format.WEBP -> checked(cleanWebp(source))
        Format.HEIF -> HeifMetadata.clean(source)
        null -> PhotoLocation.Clean.Refused(PhotoLocation.Reason.NOT_JPEG)
    }

    /**
     * [source] without its metadata, by request. The lossless [clean] first;
     * a JPEG it refuses (fail closed) is [PhotoLocation.strip]ped instead,
     * which cuts off what follows the image and every XMP, and the result
     * must then pass [clean] itself (review of `683cf157`: the strip copies a
     * part it does not parse as it is). Anything else refused stays refused.
     *
     * Suspends: both passes copy the picture, up to `MAX_SOURCE_BYTES`, and
     * run off the main thread whoever calls it (`BlockingKdfPolicyTest`).
     */
    suspend fun cleanOrCut(source: ByteArray): PhotoLocation.Scrubbed = withContext(Dispatchers.Default) {
        val refused = when (val c = clean(source)) {
            is PhotoLocation.Clean.Cleaned -> return@withContext PhotoLocation.Scrubbed.Whole(c.bytes)
            is PhotoLocation.Clean.Refused -> c.reason
        }
        if (formatOf(source) != Format.JPEG) {
            return@withContext PhotoLocation.Scrubbed.Refused(refused)
        }
        val cut = PhotoLocation.strip(source)
        // The cut is accepted only as the strict clean accepts it: the strip copies
        // what it does not parse as it is, and one platform read is not the whole file.
        val checked = if (cut === source) null else clean(cut) as? PhotoLocation.Clean.Cleaned
        if (checked == null) PhotoLocation.Scrubbed.Refused(refused) else PhotoLocation.Scrubbed.Cut(checked.bytes)
    }

    /** A rebuilt PNG or WebP, refused when the platform reader still finds metadata in it. */
    private fun checked(out: ByteArray?): PhotoLocation.Clean = when {
        out == null -> PhotoLocation.Clean.Refused(PhotoLocation.Reason.UNREADABLE)
        readsMetadata(out, 0, out.size) -> PhotoLocation.Clean.Refused(PhotoLocation.Reason.STILL_TAGGED)
        else -> PhotoLocation.Clean.Cleaned(out)
    }

    // Exif 2.3 tags the framework reads by name but names no constant for (the AndroidX one does).
    private const val TAG_BODY_SERIAL_NUMBER = "BodySerialNumber"
    private const val TAG_CAMERA_OWNER_NAME = "CameraOwnerName"
    private const val TAG_LENS_MODEL = "LensModel"

    /** What the platform reader must not find after a clean: the place, the camera, the time, the author. */
    private val TELLING_TAGS = listOf(
        ExifInterface.TAG_GPS_LATITUDE, ExifInterface.TAG_GPS_LONGITUDE, ExifInterface.TAG_GPS_TIMESTAMP,
        ExifInterface.TAG_MAKE, ExifInterface.TAG_MODEL, ExifInterface.TAG_SOFTWARE,
        ExifInterface.TAG_DATETIME, ExifInterface.TAG_DATETIME_ORIGINAL, ExifInterface.TAG_DATETIME_DIGITIZED,
        ExifInterface.TAG_ARTIST, ExifInterface.TAG_COPYRIGHT, ExifInterface.TAG_IMAGE_DESCRIPTION,
        ExifInterface.TAG_USER_COMMENT, ExifInterface.TAG_IMAGE_UNIQUE_ID, ExifInterface.TAG_MAKER_NOTE,
        TAG_BODY_SERIAL_NUMBER, TAG_CAMERA_OWNER_NAME, TAG_LENS_MODEL,
    )

    /** Whether the platform reader finds a telling tag in [b] from [from] to [to]; unreadable counts as found. */
    // The platform reader on purpose, as in PhotoLocation: an independent second reader.
    @SuppressLint("ExifInterface")
    internal fun readsMetadata(b: ByteArray, from: Int, to: Int): Boolean = try {
        val exif = ExifInterface(ByteArrayInputStream(b, from, to - from))
        // An empty value tells nothing: the platform reader gives "" for a UserComment it cannot decode.
        exif.getLatLong(FloatArray(2)) || TELLING_TAGS.any { !exif.getAttribute(it).isNullOrBlank() }
    } catch (_: Exception) {
        true
    }

    // --- PNG ---

    /** Chunks a PNG keeps: the image, its colour, its animation, its density. */
    private val PNG_KEPT = setOf(
        "IHDR", "PLTE", "IDAT", "IEND", "tRNS", "cHRM", "gAMA", "iCCP", "sBIT", "sRGB",
        "cICP", "mDCv", "cLLi", "pHYs", "bKGD", "acTL", "fcTL", "fdAT",
    )

    /**
     * The PNG [source] rebuilt from its kept chunks; `eXIf` becomes a
     * one-entry Exif when it carries an orientation, and goes otherwise.
     * Every other chunk (`tEXt`, `zTXt`, `iTXt` with XMP, `tIME`, private
     * ones) and whatever follows `IEND` goes. `null`: it does not read.
     */
    internal fun cleanPng(source: ByteArray): ByteArray? {
        val out = ByteArrayOutputStream(source.size)
        out.write(source, 0, PNG_SIGNATURE.size)
        var pos = PNG_SIGNATURE.size
        var first = true
        while (true) {
            if (source.size - pos < CHUNK_OVERHEAD) return null
            val length = u32be(source, pos)
            if (length > source.size - pos - CHUNK_OVERHEAD) return null
            val type = ascii(source, pos + 4, 4)
            val end = pos + CHUNK_OVERHEAD + length.toInt()
            if (first && type != "IHDR") return null
            first = false
            when {
                type in PNG_KEPT -> out.write(source, pos, end - pos)
                type == "eXIf" -> MinimalExif.orientation(source, pos + 8, pos + 8 + length.toInt())
                    ?.let { pngChunk(out, "eXIf", MinimalExif.tiff(it, bigEndian = true)) }
            }
            pos = end
            if (type == "IEND") return out.toByteArray()
        }
    }

    private const val CHUNK_OVERHEAD = 12

    private fun pngChunk(out: ByteArrayOutputStream, type: String, data: ByteArray) {
        val typeBytes = type.toByteArray(Charsets.US_ASCII)
        out.write(be32(data.size.toLong()))
        out.write(typeBytes)
        out.write(data)
        val crc = CRC32().apply {
            update(typeBytes)
            update(data)
        }
        out.write(be32(crc.value))
    }

    // --- WebP ---

    /** VP8X flag bits (WebP container spec): EXIF and XMP present. */
    private const val VP8X_EXIF = 0x08
    private const val VP8X_XMP = 0x04
    private const val RIFF_HEADER = 12
    private const val WEBP_CHUNK = 8

    /** Chunks a WebP keeps: the image, its alpha, its animation, its colour profile. */
    private val WEBP_KEPT = setOf("VP8X", "VP8 ", "VP8L", "ALPH", "ANIM", "ANMF", "ICCP")

    /**
     * The WebP [source] rebuilt from its kept chunks, the RIFF size and the
     * VP8X flags made to match; `EXIF` becomes a one-entry Exif when it
     * carries an orientation, `XMP ` and unknown chunks go, and so does
     * whatever follows the RIFF. `null`: it does not read.
     */
    internal fun cleanWebp(source: ByteArray): ByteArray? {
        if (source.size < RIFF_HEADER) return null
        val riffEnd = RIFF_HEADER - 4 + u32le(source, 4)
        if (riffEnd > source.size) return null
        val chunks = ByteArrayOutputStream(source.size)
        var vp8x = -1
        var exif = false
        var pos = RIFF_HEADER
        while (pos < riffEnd) {
            if (riffEnd - pos < WEBP_CHUNK) return null
            val type = ascii(source, pos, 4)
            val length = u32le(source, pos + 4)
            val padded = length + (length and 1)
            if (padded > riffEnd - pos - WEBP_CHUNK) return null
            val body = pos + WEBP_CHUNK
            when {
                type in WEBP_KEPT -> {
                    if (type == "VP8X") vp8x = chunks.size() + WEBP_CHUNK
                    chunks.write(source, pos, WEBP_CHUNK + padded.toInt())
                }
                type == "EXIF" -> {
                    // Some writers put the JPEG's "Exif\0\0" before the TIFF.
                    val tiff = if (ascii(source, body, minOf(6, length.toInt())) == "Exif\u0000\u0000") body + 6 else body
                    MinimalExif.orientation(source, tiff, body + length.toInt())?.let {
                        val data = MinimalExif.tiff(it, bigEndian = false)
                        chunks.write(type.toByteArray(Charsets.US_ASCII))
                        chunks.write(le32(data.size.toLong()))
                        chunks.write(data)
                        exif = true
                    }
                }
            }
            pos = body + padded.toInt()
        }
        val body = chunks.toByteArray()
        if (vp8x >= 0) {
            if (vp8x >= body.size) return null
            val flags = (u8(body, vp8x) and (VP8X_EXIF or VP8X_XMP).inv()) or (if (exif) VP8X_EXIF else 0)
            body[vp8x] = flags.toByte()
        }
        return "RIFF".toByteArray(Charsets.US_ASCII) + le32(4L + body.size) + "WEBP".toByteArray(Charsets.US_ASCII) + body
    }

    // --- bytes ---

    private fun u8(b: ByteArray, at: Int) = b[at].toInt() and 0xFF

    private fun ascii(b: ByteArray, at: Int, n: Int) =
        if (at + n <= b.size && n >= 0) String(b, at, n, Charsets.ISO_8859_1) else ""

    private fun u32be(b: ByteArray, at: Int): Long =
        (u8(b, at).toLong() shl 24) or (u8(b, at + 1).toLong() shl 16) or (u8(b, at + 2).toLong() shl 8) or u8(b, at + 3).toLong()

    private fun u32le(b: ByteArray, at: Int): Long =
        (u8(b, at + 3).toLong() shl 24) or (u8(b, at + 2).toLong() shl 16) or (u8(b, at + 1).toLong() shl 8) or u8(b, at).toLong()

    private fun be32(v: Long) = byteArrayOf((v shr 24).toByte(), (v shr 16).toByte(), (v shr 8).toByte(), v.toByte())

    private fun le32(v: Long) = byteArrayOf(v.toByte(), (v shr 8).toByte(), (v shr 16).toByte(), (v shr 24).toByte())
}

/**
 * TASK-715: the one Exif field that stays, the orientation — without it a
 * phone photo shows on its side. Read from IFD0 of a TIFF; written as a
 * TIFF with IFD0 holding that one entry.
 */
internal object MinimalExif {
    private const val TIFF_MAGIC = 42
    private const val ORIENTATION = 0x0112
    private const val SHORT = 3
    private const val IFD_ENTRY = 12
    private val ROTATED = 2..8

    /** Header, IFD0 with one entry, the next-IFD offset. */
    const val SIZE = 8 + 2 + IFD_ENTRY + 4

    /** Header, an empty IFD0, the next-IFD offset. */
    const val EMPTY_SIZE = 8 + 2 + 4

    /** The orientation (2..8) of the TIFF in [b] from [from] to [to]; `null` when there is none, it is 1, or it does not read. */
    fun orientation(b: ByteArray, from: Int, to: Int): Int? {
        if (to - from < 8 || to > b.size) return null
        val be = when {
            b[from] == 0x4D.toByte() && b[from + 1] == 0x4D.toByte() -> true
            b[from] == 0x49.toByte() && b[from + 1] == 0x49.toByte() -> false
            else -> return null
        }
        if (u16(b, from + 2, be) != TIFF_MAGIC) return null
        val ifd = u32(b, from + 4, be)
        if (ifd < 8 || ifd + 2 > to - from) return null
        val n = u16(b, from + ifd.toInt(), be)
        val entries = from + ifd.toInt() + 2
        if (entries + n.toLong() * IFD_ENTRY > to) return null
        for (i in 0 until n) {
            val at = entries + i * IFD_ENTRY
            if (u16(b, at, be) == ORIENTATION && u16(b, at + 2, be) == SHORT && u32(b, at + 4, be) == 1L) {
                return u16(b, at + 8, be).takeIf { it in ROTATED }
            }
        }
        return null
    }

    /** A TIFF whose IFD0 holds only [orientation]; `null` gives an empty IFD0 ([EMPTY_SIZE] bytes). */
    fun tiff(orientation: Int?, bigEndian: Boolean): ByteArray {
        val out = ByteArray(if (orientation == null) EMPTY_SIZE else SIZE)
        if (bigEndian) {
            out[0] = 0x4D
            out[1] = 0x4D
        } else {
            out[0] = 0x49
            out[1] = 0x49
        }
        put16(out, 2, TIFF_MAGIC, bigEndian)
        put16(out, 4 + (if (bigEndian) 2 else 0), 8, bigEndian)
        if (orientation != null) {
            put16(out, 8, 1, bigEndian)
            put16(out, 10, ORIENTATION, bigEndian)
            put16(out, 12, SHORT, bigEndian)
            put16(out, 14 + (if (bigEndian) 2 else 0), 1, bigEndian)
            put16(out, 18, orientation, bigEndian)
        }
        return out
    }

    private fun u16(b: ByteArray, at: Int, be: Boolean): Int {
        val x = b[at].toInt() and 0xFF
        val y = b[at + 1].toInt() and 0xFF
        return if (be) (x shl 8) or y else (y shl 8) or x
    }

    private fun u32(b: ByteArray, at: Int, be: Boolean): Long {
        val hi = u16(b, if (be) at else at + 2, be).toLong()
        val lo = u16(b, if (be) at + 2 else at, be).toLong()
        return (hi shl 16) or lo
    }

    private fun put16(b: ByteArray, at: Int, v: Int, be: Boolean) {
        if (be) {
            b[at] = (v shr 8).toByte()
            b[at + 1] = v.toByte()
        } else {
            b[at] = v.toByte()
            b[at + 1] = (v shr 8).toByte()
        }
    }
}
