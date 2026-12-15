// SPDX-License-Identifier: Apache-2.0
package org.min.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.net.Socket
import java.nio.ByteBuffer
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.service.ConscryptTlsConnector
import uniffi.min_ffi.PlatformTlsEngine

/**
 * TASK-769 AC#2 on the device: the `t1` TLS stack offers and agrees on
 * X25519MLKEM768, and the platform stack — the classic arm — does not.
 *
 * The ClientHello tests need nothing but the device. The handshake tests
 * need two TLS servers on the host, reached through `adb reverse`, and are
 * skipped without them:
 *
 *     openssl s_server -accept PQ_PORT -cert c.pem -key k.pem -www
 *     openssl s_server -accept CLASSIC_PORT -groups X25519 -cert c.pem -key k.pem -www
 *     adb reverse tcp:PQ_PORT tcp:PQ_PORT; adb reverse tcp:CLASSIC_PORT tcp:CLASSIC_PORT
 *     ./gradlew :app:connectedDebugAndroidTest \
 *       -Pandroid.testInstrumentationRunnerArguments.pqPort=PQ_PORT \
 *       -Pandroid.testInstrumentationRunnerArguments.classicPort=CLASSIC_PORT
 */
@RunWith(AndroidJUnit4::class)
class ConscryptPqGroupInstrumentedTest {

    @Test
    fun the_t1_client_hello_offers_and_shares_the_pq_group() {
        val hello = ConscryptTlsConnector().engine("example.org").takeOutgoing()
        val (groups, shares) = groupsOf(hello)
        assertEquals("first offered group", PQ_GROUP_ID, groups.first())
        assertTrue("key share for $PQ_GROUP_ID in $shares", PQ_GROUP_ID in shares)
    }

    /** Live control of the parser: the platform stack sends no PQ group. */
    @Test
    fun the_platform_client_hello_has_no_pq_group() {
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf<TrustManager>(AcceptAll), null)
        val engine = ctx.createSSLEngine("example.org", HTTPS_PORT)
        engine.useClientMode = true
        val out = ByteBuffer.allocate(engine.session.packetBufferSize)
        engine.wrap(ByteBuffer.allocate(0), out)
        out.flip()
        val (groups, shares) = groupsOf(ByteArray(out.remaining()).also { out.get(it) })
        assertTrue("the parser saw no groups", groups.isNotEmpty())
        assertFalse("platform stack offers $PQ_GROUP_ID: $groups", PQ_GROUP_ID in groups)
        assertFalse(PQ_GROUP_ID in shares)
    }

    @Test
    fun an_openssl_node_agrees_on_x25519mlkem768() {
        assertEquals(PQ_GROUP, handshakeGroup(port("pqPort")))
    }

    /** The classic arm: the stack reports it, and the core refuses it. */
    @Test
    fun a_classic_only_node_is_reported_as_x25519() {
        assertEquals("X25519", handshakeGroup(port("classicPort"))?.uppercase())
    }

    private fun port(name: String): Int {
        val value = InstrumentationRegistry.getArguments().getString(name)
        assumeTrue("no host TLS server ($name)", value != null)
        return value!!.toInt()
    }

    /** Drive one `t1` engine over a plain socket, as the core does. */
    private fun handshakeGroup(port: Int): String? = Socket("127.0.0.1", port).use { sock ->
        sock.soTimeout = TIMEOUT_MS
        val engine: PlatformTlsEngine = ConscryptTlsConnector().engine(null)
        val buf = ByteArray(READ_CHUNK)
        while (true) {
            sock.getOutputStream().write(engine.takeOutgoing())
            if (!engine.isHandshaking()) break
            val n = sock.getInputStream().read(buf)
            check(n > 0) { "node closed during the handshake" }
            engine.readTls(buf.copyOf(n))
        }
        engine.negotiatedGroup()
    }

    /** Groups of `supported_groups` and of `key_share` in a ClientHello record. */
    private fun groupsOf(record: ByteArray): Pair<List<Int>, List<Int>> {
        val b = ByteBuffer.wrap(record)
        check(b.get().toInt() == 0x16) { "not a handshake record" }
        b.position(5)
        check(b.get().toInt() == 0x01) { "not a ClientHello" }
        b.position(b.position() + 3 + 2 + 32) // length, version, random
        skip(b, u8(b)) // session id
        skip(b, u16(b)) // cipher suites
        skip(b, u8(b)) // compression
        val end = u16(b).let { it + b.position() }
        val groups = mutableListOf<Int>()
        val shares = mutableListOf<Int>()
        while (b.position() < end) {
            val type = u16(b)
            val len = u16(b)
            val next = b.position() + len
            when (type) {
                EXT_SUPPORTED_GROUPS -> repeat(u16(b) / 2) { groups += u16(b) }
                EXT_KEY_SHARE -> {
                    val sharesEnd = u16(b).let { it + b.position() }
                    while (b.position() < sharesEnd) {
                        shares += u16(b)
                        skip(b, u16(b))
                    }
                }
            }
            b.position(next)
        }
        // GREASE values (0x?a?a) are noise, not groups.
        val real = { g: Int -> g and 0x0f0f != 0x0a0a }
        return groups.filter(real) to shares.filter(real)
    }

    /** Skip [n] bytes; [n] is read before the position is, so a length prefix counts. */
    private fun skip(b: ByteBuffer, n: Int) {
        b.position(b.position() + n)
    }

    private fun u8(b: ByteBuffer) = b.get().toInt() and 0xff
    private fun u16(b: ByteBuffer) = b.short.toInt() and 0xffff

    private object AcceptAll : X509TrustManager {
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) = Unit
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) = Unit
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }

    private companion object {
        const val PQ_GROUP = "X25519MLKEM768"
        const val PQ_GROUP_ID = 0x11ec
        const val EXT_SUPPORTED_GROUPS = 0x000a
        const val EXT_KEY_SHARE = 0x0033
        const val HTTPS_PORT = 443
        const val READ_CHUNK = 16 * 1024
        const val TIMEOUT_MS = 10_000
    }
}
