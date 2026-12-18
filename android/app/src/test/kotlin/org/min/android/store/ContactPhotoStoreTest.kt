// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.min.android.media.fullPhotoHash
import org.min.android.security.ValueSealer

/**
 * TASK-402: a contact's full photo lives in a private file, sealed, named
 * by a hash of the contact's address and never by the address.
 */
class ContactPhotoStoreTest {

    @get:Rule
    val tmp = TemporaryFolder()

    /** Reverses the text: sealed is not plain, and a body it did not seal does not open. */
    private object Reverser : ValueSealer {
        override fun seal(plaintext: String) = "R" + plaintext.reversed()
        override fun unseal(blob: String) = if (blob.startsWith("R")) blob.drop(1).reversed() else null
    }

    private val peer = "ab".repeat(16)
    private val photo = ByteArray(12_668) { (it * 7).toByte() }

    @Test
    fun a_contact_photo_reads_back_sealed_and_named_by_a_hash() {
        val photos = ContactPhotoStore(tmp.root, Reverser)
        assertTrue(photos.setPhoto(peer, photo))
        assertArrayEquals(photo, photos.photo(peer))
        assertArrayEquals(fullPhotoHash(photo), photos.hash(peer))
        assertEquals(setOf(peer), photos.all(listOf(peer, "cd".repeat(16))).keys)
        val files = tmp.root.listFiles()!!.toList()
        assertEquals(1, files.size)
        assertFalse("no address in the file name", files[0].name.contains(peer))
        val plain = java.util.Base64.getEncoder().encodeToString(photo).take(40)
        assertFalse("the body is not the plain base64", files[0].readText().contains(plain))
        photos.remove(peer)
        assertNull(photos.photo(peer))
    }

    /**
     * TASK-830: the large photo is kept with the version of the full photo
     * it was cut with and read only for that version; it goes with the
     * contact's photo.
     */
    @Test
    fun a_large_photo_reads_back_only_for_its_version() {
        val photos = ContactPhotoStore(tmp.root, Reverser)
        val large = ByteArray(90_000) { (it * 13).toByte() }
        val version = fullPhotoHash(photo)
        assertTrue(photos.setPhoto(peer, photo))
        assertTrue(photos.setLarge(peer, version, large))
        assertArrayEquals(large, photos.large(peer, version))
        assertNull("another version", photos.large(peer, fullPhotoHash(ByteArray(10))))
        assertArrayEquals("the full photo is untouched", photo, photos.photo(peer))
        assertFalse(
            "no address in the file names",
            tmp.root.listFiles()!!.any { it.name.contains(peer) },
        )
        photos.removeLarge(peer)
        assertNull(photos.large(peer, version))
        assertArrayEquals("only the large one went", photo, photos.photo(peer))
        assertTrue(photos.setLarge(peer, version, large))
        photos.remove(peer)
        assertNull("the large one goes with the contact", photos.large(peer, version))
        assertEquals(0, tmp.root.listFiles()!!.size)
    }
}
