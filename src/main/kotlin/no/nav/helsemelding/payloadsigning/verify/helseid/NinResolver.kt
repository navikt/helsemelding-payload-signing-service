package no.nav.helsemelding.payloadsigning.verify.helseid

import arrow.core.Either
import arrow.core.raise.either
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.helseid.util.MsgHeadReader
import no.nav.helsemelding.payloadsigning.verify.ocspstatus.CertificateInfo
import no.nav.helsemelding.payloadsigning.verify.ocspstatus.CertificateMetadataReader.ClassifiedCertificate
import no.nav.helsemelding.payloadsigning.verify.ocspstatus.OcspStatusService
import org.w3c.dom.Document
import java.security.cert.X509Certificate
import kotlin.time.Instant

class NinResolver(
    private val tokenValidator: HelseIdTokenValidator = HelseIdTokenValidator(),
    private val ocspStatusService: OcspStatusService
) {
    fun resolve(token: String, messageGenerationDate: Instant): Either<VerificationError, String?> {
        return tokenValidator.getValidatedNin(token, messageGenerationDate)
    }

    suspend fun resolve(document: Document, certificate: X509Certificate): Either<VerificationError, String?> =
        resolveWithOcsp(document) { ocspStatusService.getOCSPStatus(certificate) }

    internal suspend fun resolveClassified(document: Document, certificate: ClassifiedCertificate): Either<VerificationError, String?> =
        resolveWithOcsp(document) { ocspStatusService.getOCSPStatusFor(certificate) }

    private suspend fun resolveWithOcsp(
        document: Document,
        lookup: suspend () -> Either<VerificationError, CertificateInfo>
    ): Either<VerificationError, String?> = either {
        val token = tokenValidator.getHelseIdTokenFromDocument(document).bind()

        val nin = token?.let {
            val date = MsgHeadReader.readGenerationTime(document).bind()
            tokenValidator.getValidatedNin(it, date).bind()
        }

        nin ?: lookup().bind().nin
    }
}
