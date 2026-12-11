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

private data class RevocationSummary(val status: CertificateStatus, val description: String)

internal fun createCertificateInfoFromOCSPResponse(
    certificate: X509Certificate,
    singleResponse: SingleResp,
    ssn: String,
    type: CertificateType,
    metadataReader: CertificateMetadataReader
): Either<VerificationError, CertificateInfo> = either {
    val certStatus = certificateMetadata { singleResponse.certStatus }.bind()
    val revocation = summarizeRevocation(certStatus).bind()
    val serialNumber = certificateMetadata { certificate.serialNumber.toString() }.bind()
    val seid = metadataReader.seidVersion(certificate).bind()
    val validFrom = certificateMetadata { formatDate(certificate.notBefore) }.bind()
    val validTo = certificateMetadata { formatDate(certificate.notAfter) }.bind()
    val issuer = certificateMetadata { certificate.issuerX500Principal.name }.bind()
    val organizationNumber = metadataReader.organizationNumber(certificate, type).bind()
    CertificateInfo(
        serialNumber = serialNumber,
        status = revocation.status,
        type = type,
        seid = seid,
        validFrom = validFrom,
        validTo = validTo,
        issuer = issuer,
        organizationNumber = organizationNumber,
        nin = ssn,
        description = revocation.description
    )
}

private fun summarizeRevocation(status: OcspCertificateStatus?): Either<VerificationError, RevocationSummary> = either {
    val summary = when (status) {
        null -> RevocationSummary(CertificateStatus.OK, "Certificate is not revoked")
        is RevokedStatus -> RevocationSummary(CertificateStatus.REVOKED, revocationDescription(status).bind())
        is UnknownStatus -> RevocationSummary(CertificateStatus.UNKNOWN, "Revocation status is unknown; the certificate may be revoked")
        else -> RevocationSummary(CertificateStatus.UNKNOWN, "Cannot determine revocation status; the certificate may be revoked")
    }
    when (summary.status) {
        CertificateStatus.REVOKED -> log.warn { "Certificate revoked: ${summary.description}" }
        CertificateStatus.UNKNOWN -> log.warn { summary.description }
        CertificateStatus.OK -> Unit
    }
    summary
}

private fun revocationDescription(status: RevokedStatus): Either<VerificationError, String> = certificateMetadata {
    if (status.hasRevocationReason()) {
        RevocationReason.getRevocationReason(status.revocationReason)
    } else {
        "Revocation status is missing; the certificate may be revoked"
    }
}

internal fun formatDate(date: Date): String {
    return SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss", Locale.forLanguageTag("nb")).format(date)
}
