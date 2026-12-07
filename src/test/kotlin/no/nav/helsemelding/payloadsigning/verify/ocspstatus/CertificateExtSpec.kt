package no.nav.helsemelding.payloadsigning.verify.ocspstatus

import arrow.core.Either
import arrow.core.flatMap
import io.kotest.assertions.arrow.core.shouldBeLeft
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.mockk.every
import io.mockk.mockk
import no.nav.helsemelding.payloadsigning.config
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.testutils.NAV_TEST_BUSINESS_POLICY_OID
import no.nav.helsemelding.payloadsigning.verify.testutils.testBusinessPolicies
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AccessDescription
import org.bouncycastle.asn1.x509.AuthorityInformationAccess
import org.bouncycastle.asn1.x509.CertificatePolicies
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.PolicyInformation
import org.bouncycastle.asn1.x509.PolicyQualifierInfo
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.Security
import java.security.cert.X509Certificate
import java.util.Date
import javax.security.auth.x500.X500Principal

/**
 * These tests target the certificate-policy-based classification used to decide whether
 * Norwegian national identity number (SSN) validation may be skipped for OCSP checks (see OcspStatusService.getOCSPStatus).
 * A wrong classification here would either bypass a security check for a personal certificate,
 * or wrongly require a national identity number from a legitimate business certificate.
 */
class CertificateExtSpec : StringSpec({

    Security.addProvider(BouncyCastleProvider())
    fun X509Certificate.organizationNumber(searchOrder: List<String> = config().organizationNumberDnSearchOrder) =
        testBusinessPolicies.typeOf(this).flatMap { getOrganizationNumber(it, searchOrder) }

    "SEID 2.0 requires an NTRNO value in the configured issuer attribute" {
        val cert = mockk<X509Certificate> {
            every { issuerX500Principal } returns X500Principal("OID.2.5.4.97=NTRNO-123456789,OU=other")
        }
        cert.getSEIDVersion(config().seid2OrganizationIdentifierOid) shouldBe Either.Right(SEIDVersion.SEID20)
        cert.getSEIDVersion("OID.2.5.4.11") shouldBe Either.Right(SEIDVersion.SEID10)

        every { cert.issuerX500Principal } returns X500Principal("OU=ntrno-123456789")
        cert.getSEIDVersion(config().seid2OrganizationIdentifierOid) shouldBe Either.Right(SEIDVersion.SEID10)
        cert.getSEIDVersion("OID.2.5.4.11") shouldBe Either.Right(SEIDVersion.SEID20)
    }

    "SEID configuration rejects malformed issuer attribute OIDs" {
        listOf("2.5.4.97", "OID.1.40.3").forEach {
            shouldThrow<IllegalArgumentException> { config().copy(seid2OrganizationIdentifierOid = it) }
        }
    }

    "only the test configuration treats the NavTest OID as a business policy" {
        val cert = certificateWithPolicy("O=Test Org", NAV_TEST_BUSINESS_POLICY_OID)
        testBusinessPolicies.typeOf(cert) shouldBe Either.Right(CertificateType.BUSINESS)
        BusinessCertificatePolicies(config().businessCertificatePolicyOids).typeOf(cert) shouldBe Either.Right(CertificateType.PERSONAL)
    }

    "a policy OID not in the business list is personal" {
        val cert = certificateWithPolicy("O=Test Org", "1.2.3.4.5.6.7.8.9")
        testBusinessPolicies.typeOf(cert) shouldBe Either.Right(CertificateType.PERSONAL)
    }

    "one unqualified Buypass policy among multiple policies is sufficient in the application" {
        val cert = buildSelfSignedCertificate("O=Test Org") { builder ->
            val policies = listOf("1.2.3.4", "2.16.578.1.26.1.0.3.2").map { PolicyInformation(ASN1ObjectIdentifier(it)) }
            builder.addExtension(Extension.certificatePolicies, false, CertificatePolicies(policies.toTypedArray()))
        }
        BusinessCertificatePolicies(config().businessCertificatePolicyOids).typeOf(cert) shouldBe Either.Right(CertificateType.BUSINESS)
    }

    "a certificate without a policy extension is personal" {
        val cert = certificateWithoutPolicy("O=Test Org")
        testBusinessPolicies.typeOf(cert) shouldBe Either.Right(CertificateType.PERSONAL)
    }

    "a listed policy with qualifiers does not classify a certificate as business" {
        val qualifiers = DERSequence(PolicyQualifierInfo("https://example.test/cps"))
        val cert = certificateWithPolicy("O=Test Org", NAV_TEST_BUSINESS_POLICY_OID, qualifiers)
        testBusinessPolicies.typeOf(cert) shouldBe Either.Right(CertificateType.PERSONAL)
    }

    "invalid configured OIDs are rejected before any certificate is processed" {
        listOf("[$NAV_TEST_BUSINESS_POLICY_OID]", "1.40.3", "2..4").forEach { oid ->
            shouldThrow<IllegalArgumentException> { BusinessCertificatePolicies(listOf(oid)) }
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

        cert.organizationNumber(listOf("O", "OU")) shouldBe Either.Right("987654321")
        cert.organizationNumber(listOf("OU", "O")) shouldBe Either.Right("001234567")
        cert.organizationNumber(listOf("CN")) shouldBe Either.Right(null)
    }

    "an empty organization-number search order or a blank attribute is rejected" {
        listOf(emptyList(), listOf("ou", " ")).forEach { order ->
            shouldThrow<IllegalArgumentException> { config().copy(organizationNumberDnSearchOrder = order) }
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

    "absent extension is distinct from a malformed extension" {
        val cert = mockk<X509Certificate>()
        every { cert.getExtensionValue(Extension.authorityInfoAccess.id) } returns null
        cert.getExtension(Extension.authorityInfoAccess.id) shouldBe Either.Right(null)

        every { cert.getExtensionValue(Extension.authorityInfoAccess.id) } returns byteArrayOf(1, 2, 3)
        cert.getExtension(Extension.authorityInfoAccess.id).shouldBeLeft()
            .shouldBeInstanceOf<VerificationError.OcspUnavailable>()
    }

    "authority information access lookup skips absent chain extensions and parses a holder extension" {
        val cert = mockk<X509Certificate> {
            every { getExtensionValue(Extension.authorityInfoAccess.id) } returns null
        }
        val absent = mockk<X509CertificateHolder> {
            every { getExtension(Extension.authorityInfoAccess) } returns null
        }
        val authorityInfoAccess = AuthorityInformationAccess(
            AccessDescription.id_ad_ocsp,
            GeneralName(GeneralName.uniformResourceIdentifier, "http://localhost/ocsp")
        )
        val issuer = mockk<X509CertificateHolder> {
            every { getExtension(Extension.authorityInfoAccess) } returns Extension(
                Extension.authorityInfoAccess,
                false,
                DEROctetString(authorityInfoAccess.encoded)
            )
        }

        cert.getAuthorityInfoAccessObject(arrayOf(absent, issuer)) shouldBe
            Either.Right(authorityInfoAccess.toASN1Primitive())
    }

    "malformed authority information access in a chain holder is a typed failure" {
        val cert = mockk<X509Certificate> {
            every { getExtensionValue(Extension.authorityInfoAccess.id) } returns null
        }
        val issuer = mockk<X509CertificateHolder> {
            every { getExtension(Extension.authorityInfoAccess) } returns Extension(
                Extension.authorityInfoAccess,
                false,
                DEROctetString(byteArrayOf(1, 2, 3))
            )
        }

        cert.getAuthorityInfoAccessObject(arrayOf(issuer)).shouldBeLeft()
            .shouldBeInstanceOf<VerificationError.OcspUnavailable>()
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
            val now = Date()
            val builder = JcaX509v3CertificateBuilder(
                subject,
                BigInteger.valueOf(System.currentTimeMillis()),
                now,
                Date(now.time + 3_600_000),
                subject,
                keyPair.public
            )
            customize(builder)
            val signer = JcaContentSignerBuilder("SHA256withRSA").build(keyPair.private)
            return JcaX509CertificateConverter().setProvider(BouncyCastleProvider()).getCertificate(builder.build(signer))
        }
    }
}
