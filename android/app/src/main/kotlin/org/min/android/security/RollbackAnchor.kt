// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.KeyGenerator
import timber.log.Timber
import uniffi.min_ffi.NodeApi

/**
 * TASK-177: rollback anchor of `messages.db`.
 *
 * Neither SQLCipher nor at-rest sealing tells an old but genuine copy of the
 * file from the current one, and an old copy carries spent MLS states: the
 * next message reuses a message key. The anchor is a generation number held
 * twice — inside the file, and as the existence of a Keystore key per
 * generation, which a copy of the app's files does not bring back. Before
 * each node start the two are compared and the anchor moves on; a file
 * behind a key that exists was rolled back, and its 1:1 states are dropped so
 * that every peer rotates onto a new handshake.
 *
 * Catches a copy older than the last node start; a copy taken while the node
 * runs and put back before the next start is not seen.
 */
enum class AnchorVerdict {
    /** The file is at the held generation. */
    INTACT,

    /** A newer generation is held than the one the file carries. */
    ROLLED_BACK,

    /** Never anchored, or no evidence either way (a wiped file, lost keys). */
    UNANCHORED,
}

/** The anchor's half the file copy cannot reach. */
interface AnchorKeys {
    fun held(): Set<Long>
    fun create(generation: Long)
    fun delete(generation: Long)
}

/** The anchor's half inside `messages.db`. */
interface AnchorFile {
    fun generation(): Long
    fun record(generation: Long)

    /** Drop the 1:1 MLS states; called with the node stopped. */
    suspend fun forgetRolledBack()
}

object RollbackAnchor {

    fun verdict(fileGeneration: Long, held: Set<Long>): AnchorVerdict = when {
        fileGeneration in held -> AnchorVerdict.INTACT
        fileGeneration > 0 && held.any { it > fileGeneration } -> AnchorVerdict.ROLLED_BACK
        else -> AnchorVerdict.UNANCHORED
    }

    /**
     * Compare, drop the states of a rolled-back file, then move the anchor.
     * Each step survives a crash after it: the next key is created before the
     * file records it, and old keys go last, so a crash leaves the file at a
     * held generation. A failed drop leaves the anchor where it was.
     */
    suspend fun check(file: AnchorFile, keys: AnchorKeys): AnchorVerdict {
        val fileGeneration = file.generation()
        val held = keys.held()
        val verdict = verdict(fileGeneration, held)
        if (verdict == AnchorVerdict.ROLLED_BACK) file.forgetRolledBack()
        val next = maxOf(held.maxOrNull() ?: 0, fileGeneration) + 1
        keys.create(next)
        file.record(next)
        held.forEach(keys::delete)
        return verdict
    }
}

/** [AnchorFile] on `identity`'s `messages.db`, through FFI. */
class NodeAnchorFile(private val api: NodeApi, private val identity: String) : AnchorFile {
    override fun generation(): Long = api.rollbackAnchor(identity).toLong()

    override fun record(generation: Long) = api.setRollbackAnchor(identity, generation.toULong())

    override suspend fun forgetRolledBack() {
        val found = api.forgetRolledBackStates(identity)
        Timber.w(
            "messages.db was rolled back: dropped %d 1:1 sessions, %d group states kept",
            found.pairSessions.toInt(),
            found.groups.toInt(),
        )
    }
}

/** [AnchorKeys] on `AndroidKeyStore`: one key per generation, per identity. */
class KeystoreAnchorKeys(identity: String) : AnchorKeys {
    private val prefix = "min_rollback_anchor_${identity}_"

    private fun keyStore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    override fun held(): Set<Long> =
        keyStore().aliases().toList()
            .filter { it.startsWith(prefix) }
            .mapNotNull { it.removePrefix(prefix).toLongOrNull() }
            .toSet()

    override fun create(generation: Long) {
        // The key is never used; its existence is the anchor.
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        gen.init(
            KeyGenParameterSpec.Builder(prefix + generation, KeyProperties.PURPOSE_ENCRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(KEY_BITS)
                .build(),
        )
        gen.generateKey()
    }

    override fun delete(generation: Long) {
        keyStore().deleteEntry(prefix + generation)
    }

    private companion object {
        const val KEYSTORE = "AndroidKeyStore"
        const val KEY_BITS = 256
    }
}
