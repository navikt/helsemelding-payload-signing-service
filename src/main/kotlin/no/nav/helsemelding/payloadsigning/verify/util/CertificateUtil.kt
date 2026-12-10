package no.nav.helsemelding.payloadsigning.verify.util

import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate

fun isSelfSigned(certificate: X509Certificate) = isSelfIssued(certificate)

internal fun isSelfIssued(certificate: X509Certificate) =
    certificate.subjectX500Principal == certificate.issuerX500Principal

private val provider = BouncyCastleProvider()

fun createCRLFile(byteArray: ByteArray): X509CRL {
    val factory = CertificateFactory.getInstance("X.509", provider)
    return factory.generateCRL(byteArray.inputStream()) as X509CRL
}
