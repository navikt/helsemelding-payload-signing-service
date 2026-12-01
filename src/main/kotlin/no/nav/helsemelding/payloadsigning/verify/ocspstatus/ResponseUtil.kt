package no.nav.helsemelding.payloadsigning.verify.ocspstatus

import arrow.core.Either
import arrow.core.raise.either
import io.github.oshai.kotlinlogging.KotlinLogging
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import org.bouncycastle.cert.ocsp.RevokedStatus
import org.bouncycastle.cert.ocsp.SingleResp
import org.bouncycastle.cert.ocsp.UnknownStatus
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import org.bouncycastle.cert.ocsp.CertificateStatus as OcspCertificateStatus

private val log = KotlinLogging.logger {}

internal fun createCertificateInfoFromOCSPResponse(
    certificate: X509Certificate,
    singleResponse: SingleResp,
    ssn: String
): Either<VerificationError, CertificateInfo> = either {
    val certStatus: OcspCertificateStatus? = certificateMetadata { singleResponse.certStatus }.bind()
    var status = CertificateStatus.UNKNOWN
    val description: String
    when (certStatus) {
        null -> {
            status = CertificateStatus.OK
            description = "Certificate is not revoked"
        }
        is RevokedStatus -> {
            status = CertificateStatus.REVOKED
            description = certificateMetadata {
                if (certStatus.hasRevocationReason()) {
                    RevocationReason.getRevocationReason(certStatus.revocationReason)
                } else {
                    "Revocation status is missing; the certificate may be revoked"
                }
            }.bind()
            log.warn { "Certificate revoked: $description" }
        }
        is UnknownStatus -> {
            log.warn { "Revocation status is unknown; the certificate may be revoked" }
            description = "Revocation status is unknown; the certificate may be revoked"
        }
        else -> {
            log.warn { "Cannot determine revocation status; the certificate may be revoked" }
            description = "Cannot determine revocation status; the certificate may be revoked"
        }
    }
    val serialNumber = certificateMetadata { certificate.serialNumber.toString() }.bind()
    val type = getCertificateType(certificate).bind()
    val seid = certificate.getSEIDVersion().bind()
    val validFrom = certificateMetadata { formatDate(certificate.notBefore) }.bind()
    val validTo = certificateMetadata { formatDate(certificate.notAfter) }.bind()
    val issuer = certificateMetadata { certificate.issuerX500Principal.name }.bind()
    val organizationNumber = certificate.getOrganizationNumber().bind()
    CertificateInfo(
        serialNumber = serialNumber,
        status = status,
        type = type,
        seid = seid,
        validFrom = validFrom,
        validTo = validTo,
        issuer = issuer,
        organizationNumber = organizationNumber,
        nin = ssn,
        description = description
    )
}

internal fun formatDate(date: Date): String {
    return SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss", Locale.forLanguageTag("nb")).format(date)
}

private fun getCertificateType(certificate: X509Certificate): Either<VerificationError, CertificateType> =
    certificate.isBusinessCertificate().map {
        if (it) CertificateType.BUSINESS else CertificateType.PERSONAL
    }
