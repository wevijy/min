// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import android.content.Context
import java.io.File
import java.security.MessageDigest
import java.util.Base64
import org.min.android.media.fullPhotoHash
import org.min.android.security.PrefSealer
import org.min.android.security.ValueSealer
import timber.log.Timber

/**
 * TASK-402: contacts' full profile photos, pulled by the node over the pair
 * (`NodeEventMore.ContactPhoto`).
 *
 * Not in the prefs, as [ProfilePhotoStore]: one file per contact in the
 * app's private files, `files/contact_photo/<name>`, its body sealed by the
 * Keystore AES-256-GCM ([ValueSealer], SEC-1c) over the base64 of the
 * photo. The file name is a hash of the contact's address, not the address.
 */
class ContactPhotoStore(
    private val dir: File,
    private val sealer: ValueSealer,
) {
    private fun file(peer: String): File = File(dir, nameOf(peer))

    /** [peer]'s full photo (JPEG or WebP bytes), or `null` when there is none or it does not open. */
    fun photo(peer: String): ByteArray? {
        val file = file(peer).takeIf { it.isFile } ?: return null
        val opened = runCatching { sealer.unseal(file.readText()) }.getOrNull()
        if (opened == null) {
            Timber.w("TASK-402: a contact's photo does not open; read as none")
            return null
        }
        return runCatching { Base64.getDecoder().decode(opened) }.getOrNull()
    }

    /** Every contact with a photo and the photo, for the screen at start. */
    fun all(peers: Collection<String>): Map<String, ByteArray> =
        peers.mapNotNull { peer -> photo(peer)?.let { peer to it } }.toMap()

    /** The version hash of [peer]'s photo, as `min:photo` names it; `null` without one. */
    fun hash(peer: String): ByteArray? = photo(peer)?.let(::fullPhotoHash)

    /** Keep [bytes] as [peer]'s photo, replacing the old one whole; `false` when it could not be written. */
    fun setPhoto(peer: String, bytes: ByteArray): Boolean {
        val file = file(peer)
        return runCatching {
            dir.mkdirs()
            val part = File(dir, "${file.name}.part")
            part.writeText(sealer.seal(Base64.getEncoder().encodeToString(bytes)))
            check(part.renameTo(file)) { "rename failed" }
        }.onFailure { Timber.w(it, "TASK-402: a contact's photo not written") }.isSuccess
    }

    /** Forget [peer]'s photo. */
    fun remove(peer: String) {
        file(peer).delete()
    }

    companion object {
        /** The directory in the app's private files. */
        const val DIR = "contact_photo"

        /** The file name of [peer]'s photo: hex of the first 16 bytes of SHA-256 of its lowercase address. */
        fun nameOf(peer: String): String =
            MessageDigest.getInstance("SHA-256")
                .digest(peer.lowercase().toByteArray())
                .take(16)
                .joinToString("") { "%02x".format(it) }

        /** The store of this app, sealed by the Keystore. */
        fun of(context: Context): ContactPhotoStore = ContactPhotoStore(File(context.filesDir, DIR), PrefSealer)
    }
}
