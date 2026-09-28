// SPDX-License-Identifier: Apache-2.0
package org.min.android

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.nio.ByteBuffer
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/**
 * TASK-99, TLS profile: the instrument that captures the ClientHello the
 * platform TLS stack (Conscrypt) sends, so the fingerprint a wrapped client
 * would carry is measured on the device and not assumed. Each capture is
 * logged under [TAG] as hex for offline JA4 analysis; the test itself only
 * checks that what it captured is a ClientHello record.
 */
@RunWith(AndroidJUnit4::class)
class ClientHelloProbeInstrumentedTest {

    @Test
    fun bare_ssl_engine() {
        capture("engine", engineHello { })
    }

    @Test
    fun ssl_engine_with_alpn() {
        capture("engine_alpn", engineHello { e ->
            e.sslParameters = e.sslParameters.apply {
                applicationProtocols = arrayOf("h2", "http/1.1")
            }
        })
    }

    private fun engineHello(configure: (SSLEngine) -> Unit): ByteArray {
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf<TrustManager>(AcceptNothing), null)
        Log.i(TAG, "provider=${ctx.provider.name} ${ctx.provider.version}")
        val engine = ctx.createSSLEngine("example.org", 443)
        engine.useClientMode = true
        configure(engine)
        val out = ByteBuffer.allocate(engine.session.packetBufferSize)
        engine.wrap(ByteBuffer.allocate(0), out)
        out.flip()
        return ByteArray(out.remaining()).also { out.get(it) }
    }

    private fun capture(name: String, hello: ByteArray) {
        Log.i(TAG, "$name=${hello.joinToString("") { "%02x".format(it) }}")
        assertEquals("handshake record", 0x16, hello[0].toInt())
        assertEquals("ClientHello", 0x01, hello[5].toInt())
    }

    /** Never reached: the probe stops after the first flight. */
    private object AcceptNothing : X509TrustManager {
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) =
            throw UnsupportedOperationException()
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) =
            throw UnsupportedOperationException()
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }

    private companion object {
        const val TAG = "CHPROBE"
    }
}
