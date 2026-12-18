// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import android.content.Context
import java.io.File
import java.util.Base64
import org.min.android.media.fullPhotoHash
import org.min.android.security.PrefSealer
import org.min.android.security.ValueSealer
import timber.log.Timber

/**
 * TASK-402: the full profile photo of an identity, kept on this phone.
 *
 * Not in the prefs: 16 KB per photo would bloat the prefs file that every
 * start reads whole (design round 3, §402 «Хранение»). One file per
 * identity in the app's private files, `files/profile_photo/<tag>`, its
 * body sealed by the same Keystore AES-256-GCM as the profile ([ValueSealer],
 * SEC-1c) over the base64 of the photo. The file name is the profile's tag
 * ([ProfileStore.fileTag], TASK-773), never the name.
 *
 * For now the photo stays here: sending it (`min:photo`, a pull over the
 * pair's Link) is the core part of TASK-402. It reads [photo] and [hash].
 */
class ProfilePhotoStore(
    private val dir: File,
    private val sealer: ValueSealer,
    private val tagOf: (String) -> String?,
) {
    private fun file(id: String): File? = tagOf(id)?.let { File(dir, it) }

    /** TASK-830: the file of [id]'s large photo, beside the full one. */
    private fun largeFile(id: String): File? = tagOf(id)?.let { File(dir, it + LARGE_SUFFIX) }

    /** The full photo of [id] (JPEG or WebP bytes), or `null` when there is none or it does not open. */
    fun photo(id: String): ByteArray? = read(file(id))

    /** TASK-830: the large photo of [id], cut from the same square as [photo]; `null` without one. */
    fun large(id: String): ByteArray? = read(largeFile(id))

    private fun read(at: File?): ByteArray? {
        val file = at?.takeIf { it.isFile } ?: return null
        val opened = runCatching { sealer.unseal(file.readText()) }.getOrNull()
        if (opened == null) {
            Timber.w("TASK-402: the full profile photo does not open; read as none")
            return null
        }
        return runCatching { Base64.getDecoder().decode(opened) }.getOrNull()
    }

    /** The version hash of [id]'s photo, as `min:photo` will name it; `null` without one. */
    fun hash(id: String): ByteArray? = photo(id)?.let(::fullPhotoHash)

    /** Keep [bytes] as [id]'s photo, replacing the old one whole; `false` when it could not be written. */
    fun setPhoto(id: String, bytes: ByteArray): Boolean = write(file(id), bytes)

    /**
     * TASK-830: keep [bytes] as [id]'s large photo (`null` forgets it). Set
     * with every [setPhoto], so it never belongs to another square.
     */
    fun setLarge(id: String, bytes: ByteArray?): Boolean {
        if (bytes == null) {
            largeFile(id)?.delete()
            return true
        }
        return write(largeFile(id), bytes)
    }

    private fun write(at: File?, bytes: ByteArray): Boolean {
        val file = at ?: return false
        return runCatching {
            dir.mkdirs()
            val part = File(dir, "${file.name}.part")
            part.writeText(sealer.seal(Base64.getEncoder().encodeToString(bytes)))
            check(part.renameTo(file)) { "rename failed" }
        }.onFailure { Timber.w(it, "TASK-402: full profile photo not written") }.isSuccess
    }

    /** Forget [id]'s photo and its large one. */
    fun remove(id: String) {
        file(id)?.delete()
        largeFile(id)?.delete()
    }

    /** After a rename the photo follows the profile to [newId], as [ProfileStore.migrate] does. */
    fun move(oldId: String, newId: String) {
        if (oldId == newId) return
        val bytes = photo(oldId) ?: return
        val large = large(oldId)
        if (setPhoto(newId, bytes) && setLarge(newId, large)) remove(oldId)
    }

    companion object {
        /** The directory in the app's private files. */
        const val DIR = "profile_photo"

        /** TASK-830: the large photo's file is the full one's name with this. */
        const val LARGE_SUFFIX = ".large"

        /** The store of this app, sealed by the Keystore, named by [profiles]' tags. */
        fun of(context: Context, profiles: ProfileStore): ProfilePhotoStore =
            ProfilePhotoStore(File(context.filesDir, DIR), PrefSealer, profiles::fileTag)
    }
}
