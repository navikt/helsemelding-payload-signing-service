package no.nav.helsemelding.payloadsigning.verify.testutils

import no.nav.helsemelding.payloadsigning.config.CertificateMetadataConfig
import no.nav.helsemelding.payloadsigning.verify.ocspstatus.CertificateMetadataReader
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.w3c.dom.Document
import java.io.ByteArrayOutputStream
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.xml.transform.TransformerFactory
import javax.xml.transform.dom.DOMSource
import javax.xml.transform.stream.StreamResult

internal const val NAV_TEST_BUSINESS_POLICY_OID = "2.16.578.1.26.1.0.9.9"
internal fun testMetadataReader(
    searchOrder: List<String> = listOf("ou", "o"),
    seid2Oid: String = "OID.2.5.4.97",
    policyOids: List<String> = listOf(NAV_TEST_BUSINESS_POLICY_OID)
) = CertificateMetadataReader(
    CertificateMetadataConfig(
        seid2OrganizationIdentifierOid = seid2Oid,
        organizationNumberDnSearchOrder = searchOrder,
        businessCertificatePolicyOids = policyOids
    )
)

internal fun Document.asByteArray(): ByteArray {
    return ByteArrayOutputStream().use {
        TransformerFactory.newInstance().newTransformer()
            .transform(DOMSource(this), StreamResult(it))
        it.toByteArray()
    }
}

private val provider = BouncyCastleProvider()
internal fun createX509Certificate(byteArray: ByteArray): X509Certificate {
    val cf = CertificateFactory.getInstance("X.509", provider)
    return try {
        cf.generateCertificate(byteArray.inputStream()) as X509Certificate
    } catch (e: CertificateException) {
        throw RuntimeException("Could not create X509Certificate from ByteArray", e)
    }
}
