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
 * TASK-402: the full profile photo lives in a private file, sealed, named
 * by the profile's tag and never by the name; it follows a rename and goes
 * with "Remove photo".
 */
class ProfilePhotoStoreTest {

    @get:Rule
    val tmp = TemporaryFolder()

    /** Reverses the text: sealed is not plain, and a body it did not seal does not open. */
    private object Reverser : ValueSealer {
        override fun seal(plaintext: String) = "R" + plaintext.reversed()
        override fun unseal(blob: String) = if (blob.startsWith("R")) blob.drop(1).reversed() else null
    }

    private fun store() = ProfilePhotoStore(tmp.root, Reverser) { name -> "tag-${name.length}-${name.hashCode()}" }

    private val photo = ByteArray(13_698) { (it * 31).toByte() }

    @Test
    fun the_photo_reads_back_with_its_hash() {
        val photos = store()
        assertTrue(photos.setPhoto("Alice", photo))
        assertArrayEquals(photo, photos.photo("Alice"))
        assertArrayEquals(fullPhotoHash(photo), photos.hash("Alice"))
        assertNull("another identity has none", photos.photo("Bob"))
    }

    @Test
    fun the_file_is_sealed_and_named_by_the_tag() {
        store().setPhoto("Alice", photo)
        val files = tmp.root.listFiles()!!.toList()
        assertEquals(1, files.size)
        assertFalse("no name in the file name", files[0].name.contains("Alice"))
        val body = files[0].readText()
        assertFalse("the body is not the plain base64", body.contains(java.util.Base64.getEncoder().encodeToString(photo).take(40)))
        files[0].writeText(java.util.Base64.getEncoder().encodeToString(photo))
        assertNull("an unsealed body reads as none", store().photo("Alice"))
    }

    @Test
    fun a_rename_moves_it_and_remove_forgets_it() {
        val photos = store()
        photos.setPhoto("Alice", photo)
        photos.move("Alice", "Alicia")
        assertNull(photos.photo("Alice"))
        assertArrayEquals(photo, photos.photo("Alicia"))
        photos.remove("Alicia")
        assertNull(photos.photo("Alicia"))
        assertEquals("nothing left behind", 0, tmp.root.listFiles()!!.size)
    }

    /** TASK-830: the large photo lives beside the full one, sealed, and moves and goes with it. */
    @Test
    fun the_large_photo_follows_the_full_one() {
        val photos = store()
        val large = ByteArray(90_000) { (it * 17).toByte() }
        photos.setPhoto("Alice", photo)
        assertTrue(photos.setLarge("Alice", large))
        assertArrayEquals(large, photos.large("Alice"))
        assertArrayEquals("the full photo is untouched", photo, photos.photo("Alice"))
        assertFalse("no name in the file names", tmp.root.listFiles()!!.any { it.name.contains("Alice") })
        photos.move("Alice", "Alicia")
        assertNull(photos.large("Alice"))
        assertArrayEquals("the large one moved too", large, photos.large("Alicia"))
        assertTrue(photos.setLarge("Alicia", null))
        assertNull("set to none", photos.large("Alicia"))
        photos.setLarge("Alicia", large)
        photos.remove("Alicia")
        assertNull(photos.large("Alicia"))
        assertEquals("nothing left behind", 0, tmp.root.listFiles()!!.size)
    }
}
