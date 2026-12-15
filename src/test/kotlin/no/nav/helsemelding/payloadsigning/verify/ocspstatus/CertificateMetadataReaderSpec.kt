package no.nav.helsemelding.payloadsigning.verify.ocspstatus

import arrow.core.Either
import arrow.core.flatMap
import io.kotest.assertions.arrow.core.shouldBeLeft
import io.kotest.assertions.arrow.core.shouldBeRight
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.mockk.every
import io.mockk.mockk
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.testutils.NAV_TEST_BUSINESS_POLICY_OID
import no.nav.helsemelding.payloadsigning.verify.testutils.testMetadataReader
import no.nav.helsemelding.payloadsigning.verify.util.toJavaDate
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.CertificatePolicies
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.PolicyInformation
import org.bouncycastle.asn1.x509.PolicyQualifierInfo
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.Security
import java.security.cert.X509Certificate
import javax.security.auth.x500.X500Principal
import kotlin.time.Clock
import kotlin.time.Duration.Companion.hours

/**
 * These tests target the certificate-policy-based classification used to decide whether
 * Norwegian national identity number (SSN) validation may be skipped for OCSP checks (see OcspStatusService.getOCSPStatus).
 * A wrong classification here would either bypass a security check for a personal certificate,
 * or wrongly require a national identity number from a legitimate business certificate.
 */
class CertificateMetadataReaderSpec : StringSpec({

    Security.addProvider(BouncyCastleProvider())
    val reader = testMetadataReader()
    fun X509Certificate.organizationNumber(metadata: CertificateMetadataReader = reader) =
        metadata.typeOf(this).flatMap { metadata.organizationNumber(this, it) }

    "SEID 2.0 requires an NTRNO value in the configured issuer attribute" {
        val ouReader = testMetadataReader(seid2Oid = "OID.2.5.4.11")
        val cert = mockk<X509Certificate> {
            every { issuerX500Principal } returns X500Principal("OID.2.5.4.97=ntrno-123456789,OU=other")
        }
        reader.seidVersion(cert) shouldBe Either.Right(SEIDVersion.SEID20)
        ouReader.seidVersion(cert) shouldBe Either.Right(SEIDVersion.SEID10)
        every { cert.issuerX500Principal } returns X500Principal("OU=NTRNO-123456789,OID.2.5.4.97=other")
        reader.seidVersion(cert) shouldBe Either.Right(SEIDVersion.SEID10)
        ouReader.seidVersion(cert) shouldBe Either.Right(SEIDVersion.SEID20)
        every { cert.issuerX500Principal } returns X500Principal("OU=NTRNO-123456789")
        reader.seidVersion(cert) shouldBe Either.Right(SEIDVersion.SEID10)
    }

    "the SEID issuer attribute must be an RFC 1779 attribute OID" {
        listOf("2.5.4.97", "OID.1.40.3").forEach { oid ->
            shouldThrow<IllegalArgumentException> { testMetadataReader(seid2Oid = oid) }
        }
    }

    "an unqualified policy in the supplied list identifies a business certificate" {
        val cert = certificateWithPolicy("O=Test Org", NAV_TEST_BUSINESS_POLICY_OID)
        reader.typeOf(cert) shouldBe Either.Right(CertificateType.BUSINESS)
    }

    "a policy OID not in the business list is personal" {
        val cert = certificateWithPolicy("O=Test Org", "1.2.3.4.5.6.7.8.9")
        reader.typeOf(cert) shouldBe Either.Right(CertificateType.PERSONAL)
    }

    "a classified certificate is reclassified when the next reader has a different business policy" {
        val certificate = certificateWithPolicy("O=Test Org", NAV_TEST_BUSINESS_POLICY_OID)
        val otherReader = testMetadataReader(policyOids = listOf("1.2.3.4"))
        val classified = reader.classify(certificate).shouldBeRight()

        classified.typeFor(reader).shouldBeRight(CertificateType.BUSINESS)
        classified.typeFor(otherReader).shouldBeRight(CertificateType.PERSONAL)
    }

    "one matching unqualified policy among multiple policies is sufficient" {
        val cert = buildSelfSignedCertificate("O=Test Org") { builder ->
            val policies = listOf("1.2.3.4", NAV_TEST_BUSINESS_POLICY_OID).map { PolicyInformation(ASN1ObjectIdentifier(it)) }
            builder.addExtension(Extension.certificatePolicies, false, CertificatePolicies(policies.toTypedArray()))
        }
        reader.typeOf(cert) shouldBe Either.Right(CertificateType.BUSINESS)
    }

    "a certificate without a policy extension is personal" {
        val cert = certificateWithoutPolicy("O=Test Org")
        reader.typeOf(cert) shouldBe Either.Right(CertificateType.PERSONAL)
    }

    "a listed policy with qualifiers does not classify a certificate as business" {
        val qualifiers = DERSequence(PolicyQualifierInfo("https://example.test/cps"))
        val cert = certificateWithPolicy("O=Test Org", NAV_TEST_BUSINESS_POLICY_OID, qualifiers)
        reader.typeOf(cert) shouldBe Either.Right(CertificateType.PERSONAL)
    }

    "invalid configured OIDs are rejected before any certificate is processed" {
        listOf("[$NAV_TEST_BUSINESS_POLICY_OID]", "1.40.3", "2..4").forEach { oid ->
            shouldThrow<IllegalArgumentException> { testMetadataReader(policyOids = listOf(oid)) }
                .message shouldBe "Invalid OID in businessCertificatePolicyOids: '$oid'"
        }
    }

    "getOrganizationNumber returns null for a personal certificate even if the DN looks like an org number" {
        val cert = certificateWithPolicy("O=123456789", "1.2.3.4.5.6.7.8.9")
        cert.organizationNumber() shouldBe Either.Right(null)
    }

    "getOrganizationNumber extracts the org number from a business certificate" {
        val cert = certificateWithPolicy("O=123456789", NAV_TEST_BUSINESS_POLICY_OID)
        cert.organizationNumber() shouldBe Either.Right("123456789")
    }

    "a prefixed OU number takes precedence over O and retains leading zeroes" {
        val cert = certificateWithPolicy("O=987654321,OU=NTRNO- 001234567", NAV_TEST_BUSINESS_POLICY_OID)

        cert.organizationNumber() shouldBe Either.Right("001234567")
    }

    "changing the search order changes which subject attribute supplies the organization number" {
        val cert = certificateWithPolicy("O=987654321,OU=NTRNO-001234567", NAV_TEST_BUSINESS_POLICY_OID)

        cert.organizationNumber(testMetadataReader(listOf("O", "OU"))) shouldBe Either.Right("987654321")
        cert.organizationNumber(testMetadataReader(listOf("OU", "O"))) shouldBe Either.Right("001234567")
        cert.organizationNumber(testMetadataReader(listOf("CN"))) shouldBe Either.Right(null)
    }

    "serial number aliases select the same attribute and retain their configured priority" {
        val cert = certificateWithPolicy("2.5.4.97=NTRNO-987654321,2.5.4.5=001234567", NAV_TEST_BUSINESS_POLICY_OID)
        for (serialNumber in listOf("serialnumber", "OID.2.5.4.5", "2.5.4.5")) {
            cert.organizationNumber(testMetadataReader(listOf(serialNumber))) shouldBe Either.Right("001234567")
            cert.organizationNumber(testMetadataReader(listOf(serialNumber, "organizationIdentifier"))) shouldBe Either.Right("001234567")
            cert.organizationNumber(testMetadataReader(listOf("organizationIdentifier", serialNumber))) shouldBe Either.Right("987654321")
        }
    }

    "a missing or unrecognized search attribute is rejected when the reader is built" {
        listOf(emptyList(), listOf("ou", " "), listOf("serial-number-typo"), listOf("OID.1.40.3")).forEach { order ->
            shouldThrow<IllegalArgumentException> { testMetadataReader(order) }
        }
    }

    "nine digits embedded in a longer RDN value are not an organization number" {
        val cert = certificateWithPolicy("O=1234567890,OU=NTRNO-123456789x", NAV_TEST_BUSINESS_POLICY_OID)

        cert.organizationNumber() shouldBe Either.Right(null)
    }

    "getOrganizationNumber returns null for a business certificate without a matching org number field" {
        val cert = certificateWithPolicy("O=Some Company Name", NAV_TEST_BUSINESS_POLICY_OID)
        cert.organizationNumber() shouldBe Either.Right(null)
    }

    "malformed certificate policy is an error rather than missing organization metadata" {
        val cert = mockk<X509Certificate> {
            every { getExtensionValue(Extension.certificatePolicies.id) } returns byteArrayOf(1, 2, 3)
        }

        cert.organizationNumber().shouldBeLeft().shouldBeInstanceOf<VerificationError.OcspUnavailable>()
    }
}) {
    companion object {
        private fun certificateWithPolicy(subjectDn: String, policyOid: String, qualifiers: DERSequence? = null): X509Certificate {
            return buildSelfSignedCertificate(subjectDn) { builder ->
                val policies = CertificatePolicies(PolicyInformation(ASN1ObjectIdentifier(policyOid), qualifiers))
                builder.addExtension(Extension.certificatePolicies, false, policies)
            }
        }

        private fun certificateWithoutPolicy(subjectDn: String): X509Certificate {
            return buildSelfSignedCertificate(subjectDn) { }
        }

        private fun buildSelfSignedCertificate(subjectDn: String, customize: (JcaX509v3CertificateBuilder) -> Unit): X509Certificate {
            val keyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
            val subject = X500Name(subjectDn)
            val now = Clock.System.now()
            val builder = JcaX509v3CertificateBuilder(
                subject,
                BigInteger.valueOf(now.toEpochMilliseconds()),
                now.toJavaDate(),
                (now + 1.hours).toJavaDate(),
                subject,
                keyPair.public
            )
            customize(builder)
            val signer = JcaContentSignerBuilder("SHA256withRSA").build(keyPair.private)
            return JcaX509CertificateConverter().setProvider(BouncyCastleProvider()).getCertificate(builder.build(signer))
        }
    }
}
