package no.nav.helsemelding.payloadsigning.verify.ocspstatus

import arrow.core.Either
import io.kotest.assertions.arrow.core.shouldBeLeft
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.mockk.every
import io.mockk.mockk
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AccessDescription
import org.bouncycastle.asn1.x509.AuthorityInformationAccess
import org.bouncycastle.asn1.x509.CertificatePolicies
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.PolicyInformation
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

/**
 * These tests target the certificate-policy-based classification used to decide whether
 * Norwegian national identity number (SSN) validation may be skipped for OCSP checks (see OcspStatusService.getOCSPStatus).
 * A wrong classification here would either bypass a security check for a personal certificate,
 * or wrongly require a national identity number from a legitimate business certificate.
 */
class CertificateExtSpec : StringSpec({

    Security.addProvider(BouncyCastleProvider())
    "isBusinessCertificate returns true for a known business policy OID" {
        val cert = certificateWithPolicy("O=Test Org", "2.16.578.1.26.1.0.9.9")
        cert.isBusinessCertificate() shouldBe Either.Right(true)
    }

    "isBusinessCertificate returns false for a policy OID not in the business list" {
        val cert = certificateWithPolicy("O=Test Org", "1.2.3.4.5.6.7.8.9")
        cert.isBusinessCertificate() shouldBe Either.Right(false)
    }

    "isBusinessCertificate returns false when certificate has no certificate policies extension" {
        val cert = certificateWithoutPolicy("O=Test Org")
        cert.isBusinessCertificate() shouldBe Either.Right(false)
    }

    "getOrganizationNumber returns null for a personal certificate even if the DN looks like an org number" {
        val cert = certificateWithPolicy("O=123456789", "1.2.3.4.5.6.7.8.9")
        cert.getOrganizationNumber() shouldBe Either.Right(null)
    }

    "getOrganizationNumber extracts the org number from a business certificate" {
        val cert = certificateWithPolicy("O=123456789", "2.16.578.1.26.1.0.9.9")
        cert.getOrganizationNumber() shouldBe Either.Right("123456789")
    }

    "a prefixed OU number takes precedence over O and retains leading zeroes" {
        val cert = certificateWithPolicy("O=987654321,OU=NTRNO- 001234567", "2.16.578.1.26.1.0.9.9")

        cert.getOrganizationNumber() shouldBe Either.Right("001234567")
    }

    "nine digits embedded in a longer RDN value are not an organization number" {
        val cert = certificateWithPolicy("O=1234567890,OU=NTRNO-123456789x", "2.16.578.1.26.1.0.9.9")

        cert.getOrganizationNumber() shouldBe Either.Right(null)
    }

    "getOrganizationNumber returns null for a business certificate without a matching org number field" {
        val cert = certificateWithPolicy("O=Some Company Name", "2.16.578.1.26.1.0.9.9")
        cert.getOrganizationNumber() shouldBe Either.Right(null)
    }

    "malformed certificate policy is an error rather than missing organization metadata" {
        val cert = mockk<X509Certificate> {
            every { getExtensionValue(Extension.certificatePolicies.id) } returns byteArrayOf(1, 2, 3)
        }

        cert.getOrganizationNumber().shouldBeLeft().shouldBeInstanceOf<VerificationError.OcspUnavailable>()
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
        private fun certificateWithPolicy(subjectDn: String, policyOid: String): X509Certificate {
            return buildSelfSignedCertificate(subjectDn) { builder ->
                val policies = CertificatePolicies(arrayOf(PolicyInformation(ASN1ObjectIdentifier(policyOid))))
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
