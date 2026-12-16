package no.nav.helsemelding.payloadsigning.verify.ocspstatus

import arrow.core.Either
import io.kotest.assertions.arrow.core.shouldBeLeft
import io.kotest.assertions.arrow.core.shouldBeRight
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.mockk.every
import io.mockk.mockk
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.testutils.testMetadataReader
import org.bouncycastle.asn1.x509.CRLReason
import org.bouncycastle.cert.ocsp.RevokedStatus
import org.bouncycastle.cert.ocsp.SingleResp
import org.bouncycastle.cert.ocsp.UnknownStatus
import java.math.BigInteger
import java.security.cert.X509Certificate
import java.util.Date
import java.util.TimeZone
import javax.security.auth.x500.X500Principal

class ResponseUtilSpec : StringSpec({
    val metadataReader = testMetadataReader()
    val certificate = mockk<X509Certificate> {
        every { serialNumber } returns BigInteger.ONE
        every { notBefore } returns Date(999)
        every { notAfter } returns Date(1_999)
        every { issuerX500Principal } returns X500Principal("CN=Test CA")
        every { getExtensionValue(any()) } returns null
    }

    "certificate validity is rendered to whole seconds in the system time zone" {
        val response = mockk<SingleResp> { every { certStatus } returns null }
        val originalZone = TimeZone.getDefault()
        try {
            TimeZone.setDefault(TimeZone.getTimeZone("America/New_York"))
            val info = createCertificateInfoFromOCSPResponse(certificate, response, "", CertificateType.PERSONAL, metadataReader)
                .shouldBeRight()

            info.validFrom shouldBe "1969-12-31T19:00:00"
            info.validTo shouldBe "1969-12-31T19:00:01"
        } finally {
            TimeZone.setDefault(originalZone)
        }
    }

    "unknown revocation status preserves uncertainty in the English description" {
        val response = mockk<SingleResp> {
            every { certStatus } returns UnknownStatus()
        }

        val info = createCertificateInfoFromOCSPResponse(certificate, response, "", CertificateType.PERSONAL, metadataReader)
            .shouldBeInstanceOf<Either.Right<CertificateInfo>>().value

        info.status shouldBe CertificateStatus.UNKNOWN
        info.description shouldBe "Revocation status is unknown; the certificate may be revoked"
    }

    "revoked status without a reason retains the missing-status qualification" {
        val revokedStatus = mockk<RevokedStatus> {
            every { hasRevocationReason() } returns false
        }
        val response = mockk<SingleResp> {
            every { certStatus } returns revokedStatus
        }

        val info = createCertificateInfoFromOCSPResponse(certificate, response, "", CertificateType.PERSONAL, metadataReader)
            .shouldBeInstanceOf<Either.Right<CertificateInfo>>().value

        info.status shouldBe CertificateStatus.REVOKED
        info.description shouldBe "Revocation status is missing; the certificate may be revoked"
    }

    "good status describes a certificate that is not revoked" {
        val response = mockk<SingleResp> {
            every { certStatus } returns null
        }

        val info = createCertificateInfoFromOCSPResponse(certificate, response, "", CertificateType.PERSONAL, metadataReader)
            .shouldBeInstanceOf<Either.Right<CertificateInfo>>().value

        info.status shouldBe CertificateStatus.OK
        info.description shouldBe "Certificate is not revoked"
    }

    "revoked status preserves both known and unmapped reasons" {
        val response = mockk<SingleResp>()

        mapOf(CRLReason.keyCompromise to "KEY_COMPROMISE", CRLReason.privilegeWithdrawn to "9").forEach { (reason, description) ->
            every { response.certStatus } returns RevokedStatus(Date(0), reason)

            val info = createCertificateInfoFromOCSPResponse(certificate, response, "", CertificateType.PERSONAL, metadataReader)
                .shouldBeRight()
            info.status shouldBe CertificateStatus.REVOKED
            info.description shouldBe description
        }
    }

    "report construction preserves metadata errors and their causes" {
        val cause = IllegalArgumentException("Unreadable issuer metadata")
        val unreadableCertificate = mockk<X509Certificate> {
            every { serialNumber } returns BigInteger.ONE
            every { issuerX500Principal } throws cause
        }
        val response = mockk<SingleResp> {
            every { certStatus } returns null
        }

        createCertificateInfoFromOCSPResponse(unreadableCertificate, response, "", CertificateType.PERSONAL, metadataReader)
            .shouldBeLeft(VerificationError.OcspUnavailable("Unreadable issuer metadata", cause))
    }

    "revocation reason descriptions follow protocol codes, with decimal fallback for unmapped values" {
        mapOf(
            0 to "UNSPECIFIED",
            1 to "KEY_COMPROMISE",
            2 to "CA_COMPROMISE",
            3 to "AFFILIATION_CHANGED",
            4 to "SUPERSEDED",
            5 to "CESSATION_OF_OPERATION",
            6 to "CERTIFICATE_HOLD",
            -1 to "-1",
            7 to "7",
            9 to "9"
        ).forEach { (code, description) ->
            RevocationReason.getRevocationReason(code) shouldBe description
        }
    }
})
