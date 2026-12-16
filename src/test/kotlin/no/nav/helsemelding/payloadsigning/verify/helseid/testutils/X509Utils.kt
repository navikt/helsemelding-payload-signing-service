package no.nav.helsemelding.payloadsigning.verify.helseid.testutils

import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.NoSuchAlgorithmException
import java.security.cert.CertificateEncodingException
import java.security.cert.X509Certificate
import java.util.HexFormat
import javax.security.auth.x500.X500Principal

object X509Utils {
    private const val SHA256 = "SHA-256"

    fun getIssuerDN(certificate: X509Certificate): String = getName(certificate.issuerX500Principal)

    fun getSubjectDN(certificate: X509Certificate): String = getName(certificate.subjectX500Principal)

    fun toString(certificate: X509Certificate): String =
        getSubjectDN(certificate) + " issued by " +
            getIssuerDN(certificate) + " with serial number " +
            certificate.serialNumber

    fun thumbprintHex(certificate: X509Certificate, algorithm: String = SHA256): String =
        HexFormat.of().formatHex(thumbprint(certificate, algorithm))

    fun thumbprint(certificate: X509Certificate, algorithm: String = SHA256): ByteArray =
        try {
            MessageDigest.getInstance(algorithm).digest(certificate.encoded)
        } catch (e: GeneralSecurityException) {
            throw when (e) {
                is NoSuchAlgorithmException, is CertificateEncodingException ->
                    SecurityException("failed to get certificate's thumbprint", e)
                else -> e
            }
        }

    private fun getName(principal: X500Principal): String = principal.getName(X500Principal.RFC1779)
        .replace("OID.2.5.4.5", "SERIALNUMBER")
        .replace("OID.2.5.4.97", "organizationIdentifier")
}
