package org.min.android.ui.rosters

import java.security.MessageDigest

/**
 * GROUP-leave/remove S3: pubkey-hex (128 chars = 64B) → dest_hash-hex
 * (32 chars = 16B). Зеркало `PublicIdentity::hash()` из min-identity:
 * `SHA-256(X25519_pub || Ed25519_pub)[..16]` — pubkey уже сериализован в
 * этом порядке (см. min-identity::PublicIdentity::to_bytes).
 *
 * Возврат `null` если hex малформ (форма не 128 char или некорректные
 * символы) — caller должен silently dropp'нуть.
 */
fun pubkeyHexToDestHashHex(pubkeyHex: String): String? {
    if (pubkeyHex.length != 128) return null
    val bytes = ByteArray(64)
    for (i in 0 until 64) {
        val hi = Character.digit(pubkeyHex[i * 2], 16)
        val lo = Character.digit(pubkeyHex[i * 2 + 1], 16)
        if (hi < 0 || lo < 0) return null
        bytes[i] = ((hi shl 4) or lo).toByte()
    }
    val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
    val sb = StringBuilder(32)
    for (i in 0 until 16) {
        sb.append("%02x".format(digest[i].toInt() and 0xFF))
    }
    return sb.toString()
}
