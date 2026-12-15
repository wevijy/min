// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult
import javax.net.ssl.SSLEngineResult.HandshakeStatus
import javax.net.ssl.SSLException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import org.conscrypt.Conscrypt
import uniffi.min_ffi.PlatformTlsConnector
import uniffi.min_ffi.PlatformTlsEngine
import uniffi.min_ffi.TlsEngineException

/**
 * Profile `t1`: the TLS stack for the Rust core — Conscrypt bundled with
 * the app (TASK-769), not the platform's: it offers X25519MLKEM768 by default
 * and names the group it agreed on. The provider is local to this context;
 * the rest of the app keeps the platform stack. The core owns the socket and
 * drives each [SSLEngine] as a byte machine; after the handshake it refuses
 * any group but X25519MLKEM768 and checks the pin `k`, before any byte of
 * the `n1` layer goes out, so no chain is verified here — a node on a bare
 * IP has none.
 */
class ConscryptTlsConnector : PlatformTlsConnector {
    private val context: SSLContext = SSLContext.getInstance("TLS", Conscrypt.newProvider()).apply {
        init(null, arrayOf<TrustManager>(PinCheckedInCore), null)
    }

    override fun engine(sni: String?): PlatformTlsEngine = failures {
        // No host ⇒ no SNI extension; a host sends it. Nothing verifies it.
        val engine = if (sni != null) context.createSSLEngine(sni, HTTPS_PORT) else context.createSSLEngine()
        engine.useClientMode = true
        // ALPN `http/1.1` as the system HTTPS client sends (§3.11.7 table).
        engine.sslParameters = engine.sslParameters.apply { applicationProtocols = arrayOf(ALPN) }
        engine.beginHandshake()
        ConscryptTlsEngine(engine)
    }

    /** Accepts any chain: the pin, checked in the core, is the check. */
    private object PinCheckedInCore : X509TrustManager {
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) =
            throw UnsupportedOperationException("client mode only")
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) = Unit
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }

    private companion object {
        /** Only names the session for the engine; the core owns the socket. */
        const val HTTPS_PORT = 443
        const val ALPN = "http/1.1"
    }
}

/** One connection: network bytes in and out, plaintext through. */
private class ConscryptTlsEngine(private val engine: SSLEngine) : PlatformTlsEngine {
    /** Network bytes not yet unwrapped; kept in write mode between calls. */
    private var netIn: ByteBuffer = ByteBuffer.allocate(engine.session.packetBufferSize)
    private var netOut: ByteBuffer = ByteBuffer.allocate(engine.session.packetBufferSize)
    private var app: ByteBuffer = ByteBuffer.allocate(engine.session.applicationBufferSize)
    private val outgoing = ByteArrayOutputStream()

    @Synchronized
    override fun takeOutgoing(): ByteArray = failures {
        runTasks()
        if (engine.handshakeStatus == HandshakeStatus.NEED_WRAP) wrap(EMPTY)
        outgoing.toByteArray().also { outgoing.reset() }
    }

    @Synchronized
    override fun readTls(data: ByteArray): ByteArray = failures {
        if (netIn.remaining() < data.size) netIn = grown(netIn, netIn.position() + data.size)
        netIn.put(data).flip()
        val plain = ByteArrayOutputStream()
        try {
            while (netIn.hasRemaining()) {
                val res = engine.unwrap(netIn, app)
                when (res.status) {
                    SSLEngineResult.Status.BUFFER_OVERFLOW -> {
                        app = grown(app, app.capacity() * 2)
                        continue
                    }
                    SSLEngineResult.Status.BUFFER_UNDERFLOW -> break
                    else -> Unit
                }
                app.flip()
                plain.write(app.array(), app.position(), app.remaining())
                app.clear()
                if (res.status == SSLEngineResult.Status.CLOSED) break
                runTasks()
                val wrapped = engine.handshakeStatus == HandshakeStatus.NEED_WRAP
                if (wrapped) wrap(EMPTY)
                if (res.bytesConsumed() == 0 && res.bytesProduced() == 0 && !wrapped) break
            }
        } finally {
            netIn.compact()
        }
        plain.toByteArray()
    }

    @Synchronized
    override fun writePlain(data: ByteArray) = failures { wrap(ByteBuffer.wrap(data)) }

    @Synchronized
    override fun isHandshaking(): Boolean =
        engine.handshakeStatus != HandshakeStatus.NOT_HANDSHAKING &&
            engine.handshakeStatus != HandshakeStatus.FINISHED

    @Synchronized
    override fun peerSpkiDer(): ByteArray? = try {
        engine.session.peerCertificates.firstOrNull()?.publicKey?.encoded
    } catch (_: SSLPeerUnverifiedException) {
        null
    }

    /**
     * The agreed key-agreement group, by BoringSSL's name; null before the
     * handshake or if the stack cannot tell — the core then refuses.
     */
    @Synchronized
    override fun negotiatedGroup(): String? = try {
        Conscrypt.getGroupName(engine)
    } catch (_: IllegalArgumentException) {
        null
    }

    /** Wrap all of [src] (or one handshake flight for [EMPTY]) into [outgoing]. */
    private fun wrap(src: ByteBuffer) {
        while (true) {
            netOut.clear()
            val res = engine.wrap(src, netOut)
            if (res.status == SSLEngineResult.Status.BUFFER_OVERFLOW) {
                netOut = ByteBuffer.allocate(netOut.capacity() * 2)
                continue
            }
            netOut.flip()
            outgoing.write(netOut.array(), 0, netOut.limit())
            runTasks()
            if (res.status == SSLEngineResult.Status.CLOSED) return
            if (src.hasRemaining() || engine.handshakeStatus == HandshakeStatus.NEED_WRAP) continue
            return
        }
    }

    /** A buffer of [capacity] holding what [buf] (in write mode) holds. */
    private fun grown(buf: ByteBuffer, capacity: Int): ByteBuffer {
        buf.flip()
        return ByteBuffer.allocate(capacity).also { it.put(buf) }
    }

    private fun runTasks() {
        while (engine.handshakeStatus == HandshakeStatus.NEED_TASK) {
            engine.delegatedTask?.run() ?: return
        }
    }

    private companion object {
        val EMPTY: ByteBuffer = ByteBuffer.allocate(0)
    }
}

/** Every stack failure reaches the core as a [TlsEngineException]. */
private inline fun <T> failures(block: () -> T): T = try {
    block()
} catch (e: SSLException) {
    throw TlsEngineException.Failed(e.toString())
} catch (e: IllegalStateException) {
    throw TlsEngineException.Failed(e.toString())
}
