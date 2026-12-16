// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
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

    /**
     * TASK-782: the check when the key that tags the anchors is gone while
     * anchors tagged by it stay ([AnchorTags]): no generation can be read,
     * and no evidence here is what a rollback that took the key would
     * leave, so a file that was anchored once is taken as rolled back.
     */
    suspend fun checkUntagged(file: AnchorFile): AnchorVerdict {
        if (file.generation() <= 0) return AnchorVerdict.UNANCHORED
        file.forgetRolledBack()
        return AnchorVerdict.ROLLED_BACK
    }
}

/** The key that tags account names in anchor aliases: the seam the JVM tests fake. */
interface AnchorTagKey {
    fun exists(): Boolean
    fun create()
    fun mac(data: ByteArray): ByteArray
}

/** [AnchorTagKey] as a non-exportable HMAC key in `AndroidKeyStore`. */
object AndroidKeystoreTagKey : AnchorTagKey {
    private const val KEYSTORE = "AndroidKeyStore"
    private const val MAC = "HmacSHA256"

    /** Starts with neither anchor prefix, so no anchor reads it as one. */
    private const val ALIAS = "min_rollback_tag_key"

    private fun keyStore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    override fun exists(): Boolean = keyStore().containsAlias(ALIAS)

    override fun create() {
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, KEYSTORE)
        gen.init(KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN).build())
        gen.generateKey()
    }

    override fun mac(data: ByteArray): ByteArray {
        val key = keyStore().getKey(ALIAS, null) as SecretKey
        return Mac.getInstance(MAC).apply { init(key) }.doFinal(data)
    }
}

/**
 * TASK-782: the tag that names an account in anchor aliases: an HMAC of the
 * name under a key that lives in the Keystore and never leaves it. Not the
 * profile's tag (TASK-773): that one's secret lies in the app's files, and
 * a rollback of the files that replaced it would move every alias off the
 * account, so the anchor would read as never set.
 *
 * The key is made on first use, but not while anchors tagged by a key
 * stay: one that is gone beside them is a rollback's trace or a fault, and
 * a fresh key would read them as absent. Then [tag] is `null`, and
 * [AnchorStart] takes the file as rolled back before it makes a new key.
 */
class AnchorTags(private val key: AnchorTagKey, private val aliases: AnchorAliases = AndroidKeystoreAliases) {

    fun tag(name: String): String? {
        if (!key.exists()) {
            if (aliases.list().any { it.startsWith(KeystoreAnchorKeys.TAGGED_PREFIX) }) return null
            key.create()
        }
        return key.mac(name.toByteArray(Charsets.UTF_8)).copyOf(TAG_BYTES).joinToString("") { "%02x".format(it) }
    }

    /** A new key, after [RollbackAnchor.checkUntagged] took the file as rolled back. */
    fun rekey() = key.create()

    private companion object {
        /** 128 bits of the MAC name an account. */
        const val TAG_BYTES = 16
    }
}

/**
 * TASK-782: the anchor's check as a node start makes it: aliases an earlier
 * build named by an account move to the tag first (a move that fails does
 * not stop the check, which reads both), then the check under the tag.
 * With the tag key gone beside its anchors the file is taken as rolled
 * back once, and the anchor starts over under a new key.
 */
class AnchorStart(private val tags: AnchorTags, private val aliases: AnchorAliases = AndroidKeystoreAliases) {

    suspend fun check(identity: String, file: AnchorFile): AnchorVerdict {
        runCatching { KeystoreAnchorKeys.moveNamedAliases(tags::tag, aliases) }
            .onFailure { Timber.w(it, "TASK-782: anchor aliases named by an account not moved") }
        tags.tag(identity)?.let { return RollbackAnchor.check(file, KeystoreAnchorKeys(identity, it, aliases)) }
        Timber.e("TASK-782: the anchor tag key is gone beside its anchors; the file is taken as rolled back")
        val verdict = RollbackAnchor.checkUntagged(file)
        tags.rekey()
        val tag = tags.tag(identity) ?: return verdict
        RollbackAnchor.check(file, KeystoreAnchorKeys(identity, tag, aliases))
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

/** The Keystore as the anchor sees it, by alias: the seam the JVM tests fake. */
interface AnchorAliases {
    fun list(): List<String>
    fun contains(alias: String): Boolean
    fun generate(alias: String)
    fun delete(alias: String)
}

/** [AnchorAliases] on `AndroidKeyStore`. */
object AndroidKeystoreAliases : AnchorAliases {
    private const val KEYSTORE = "AndroidKeyStore"
    private const val KEY_BITS = 256

    private fun keyStore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    override fun list(): List<String> = keyStore().aliases().toList()

    override fun contains(alias: String): Boolean = keyStore().containsAlias(alias)

    override fun generate(alias: String) {
        // The key is never used; its existence is the anchor.
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        gen.init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(KEY_BITS)
                .build(),
        )
        gen.generateKey()
    }

    override fun delete(alias: String) {
        keyStore().deleteEntry(alias)
    }
}

/**
 * [AnchorKeys] in the Keystore: one key per generation, per identity.
 *
 * TASK-782: the alias names the account by its [tag] ([AnchorTags]), not
 * by the name: aliases live in the keystore database outside the app's
 * directory, a disk image carries them, and an account renamed away left
 * its name there for good. An earlier
 * build's aliases, `min_rollback_anchor_<name>_<generation>`, count as held
 * and go with the rest, so a start whose [moveNamedAliases] did not run or
 * was cut still reads the anchor whole.
 */
class KeystoreAnchorKeys(
    identity: String,
    tag: String,
    private val aliases: AnchorAliases = AndroidKeystoreAliases,
) : AnchorKeys {
    private val prefix = "$TAGGED_PREFIX${tag}_"
    private val named = "$NAMED_PREFIX${identity}_"

    override fun held(): Set<Long> =
        aliases.list()
            .flatMap { alias -> listOf(prefix, named).filter { alias.startsWith(it) }.map { alias.removePrefix(it) } }
            .mapNotNull { it.toLongOrNull() }
            .toSet()

    override fun create(generation: Long) {
        val alias = prefix + generation
        aliases.generate(alias)
        check(aliases.contains(alias)) { "TASK-782: anchor key $generation not in the Keystore" }
    }

    override fun delete(generation: Long) {
        aliases.delete(prefix + generation)
        aliases.delete(named + generation)
    }

    companion object {
        /** TASK-782: `min_anchor_<tag>_<generation>`; no name-bearing alias starts so. */
        const val TAGGED_PREFIX = "min_anchor_"

        /** An earlier build's `min_rollback_anchor_<name>_<generation>`. */
        const val NAMED_PREFIX = "min_rollback_anchor_"

        /**
         * TASK-782: move every alias an earlier build named by an account,
         * that of an account renamed away included, to the account's tag
         * under [tagOf]. Each old alias goes only once the new one is in the
         * Keystore, so a cut anywhere leaves the generation held under one
         * name or both, and the next start finishes. A name whose tag does
         * not open keeps its alias.
         */
        fun moveNamedAliases(tagOf: (String) -> String?, aliases: AnchorAliases = AndroidKeystoreAliases) {
            for (old in aliases.list()) {
                if (!old.startsWith(NAMED_PREFIX)) continue
                val rest = old.removePrefix(NAMED_PREFIX)
                // A name may hold '_'; the generation follows the last one.
                val cut = rest.lastIndexOf('_')
                if (cut <= 0) continue
                val generation = rest.substring(cut + 1).toLongOrNull() ?: continue
                val tag = tagOf(rest.substring(0, cut)) ?: continue
                val new = "$TAGGED_PREFIX${tag}_$generation"
                if (!aliases.contains(new)) aliases.generate(new)
                if (aliases.contains(new)) aliases.delete(old)
            }
        }
    }
}
