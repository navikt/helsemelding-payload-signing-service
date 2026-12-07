package no.nav.helsemelding.payloadsigning.verify.ocspstatus

import arrow.core.Either
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.mockk.every
import io.mockk.mockk
import no.nav.helsemelding.payloadsigning.config
import org.bouncycastle.cert.ocsp.RevokedStatus
import org.bouncycastle.cert.ocsp.SingleResp
import org.bouncycastle.cert.ocsp.UnknownStatus
import java.math.BigInteger
import java.security.cert.X509Certificate
import java.util.Date
import javax.security.auth.x500.X500Principal

class ResponseUtilSpec : StringSpec({
    val seid2Oid = config().seid2OrganizationIdentifierOid
    val dnSearchOrder = config().organizationNumberDnSearchOrder
    val certificate = mockk<X509Certificate> {
        every { serialNumber } returns BigInteger.ONE
        every { notBefore } returns Date(0)
        every { notAfter } returns Date(1_000)
        every { issuerX500Principal } returns X500Principal("CN=Test CA")
        every { getExtensionValue(any()) } returns null
    }

    "unknown revocation status preserves uncertainty in the English description" {
        val response = mockk<SingleResp> {
            every { certStatus } returns UnknownStatus()
        }

        val info = createCertificateInfoFromOCSPResponse(certificate, response, "", CertificateType.PERSONAL, seid2Oid, dnSearchOrder)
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

        val info = createCertificateInfoFromOCSPResponse(certificate, response, "", CertificateType.PERSONAL, seid2Oid, dnSearchOrder)
            .shouldBeInstanceOf<Either.Right<CertificateInfo>>().value

        info.status shouldBe CertificateStatus.REVOKED
        info.description shouldBe "Revocation status is missing; the certificate may be revoked"
    }

    "good status describes a certificate that is not revoked" {
        val response = mockk<SingleResp> {
            every { certStatus } returns null
        }

        val info = createCertificateInfoFromOCSPResponse(certificate, response, "", CertificateType.PERSONAL, seid2Oid, dnSearchOrder)
            .shouldBeInstanceOf<Either.Right<CertificateInfo>>().value

        info.status shouldBe CertificateStatus.OK
        info.description shouldBe "Certificate is not revoked"
    }
})
