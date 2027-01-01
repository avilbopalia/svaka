package com.svaka.messenger.security.attestation

import android.content.Context
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

class TrustAnchorException(message: String) : IllegalStateException(message)

/**
 * Loads Google hardware attestation root certificates provisioned in
 * assets/security/attestation `.der` files. Fails closed if none are present (no hardcoded dev roots).
 */
object TrustAnchorStore {
    const val ASSET_DIR = "security/attestation"

    fun fromDer(roots: List<ByteArray>): List<ByteArray> {
        if (roots.isEmpty()) throw TrustAnchorException("E-2006 no hardware attestation roots configured")
        val cf = CertificateFactory.getInstance("X.509")
        val parsed = roots.map { der ->
            try {
                cf.generateCertificate(der.inputStream()) as X509Certificate
            } catch (e: Exception) {
                throw TrustAnchorException("invalid root certificate DER: ${e.message}")
            }
        }
        if (parsed.distinctBy { it.encoded.joinToString("") { b -> "%02x".format(b) } }.size != parsed.size) {
            throw TrustAnchorException("duplicate hardware attestation root")
        }
        return parsed.map { it.encoded }
    }

    fun loadFromAssets(context: Context, assetDir: String = ASSET_DIR): List<ByteArray> {
        val names = context.assets.list(assetDir)?.filter { it.endsWith(".der", ignoreCase = true) }?.sorted() ?: emptyList()
        if (names.isEmpty()) {
            throw TrustAnchorException(
                "E-2006 no official Google hardware attestation root certificates in assets/$assetDir",
            )
        }
        val roots = names.map { name -> context.assets.open("$assetDir/$name").use { it.readBytes() } }
        return fromDer(roots)
    }

    fun loadPolicy(context: Context, configure: AttestationPolicy.() -> AttestationPolicy = { this }): AttestationPolicy =
        AttestationPolicy(trustedRootsDer = loadFromAssets(context)).configure()
}
