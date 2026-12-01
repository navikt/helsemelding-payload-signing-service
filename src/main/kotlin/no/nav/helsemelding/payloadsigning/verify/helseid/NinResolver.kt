package no.nav.helsemelding.payloadsigning.verify.helseid

import arrow.core.Either
import arrow.core.raise.either
import arrow.core.raise.ensureNotNull
import io.github.oshai.kotlinlogging.KotlinLogging
import no.nav.helsemelding.payloadsigning.config
import no.nav.helsemelding.payloadsigning.keystore.KeyStoreManager
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.helseid.util.msgHeadNamespaceContext
import no.nav.helsemelding.payloadsigning.verify.ocspstatus.OcspStatusService
import no.nav.helsemelding.payloadsigning.verify.util.HttpClientUtil
import org.w3c.dom.Document
import java.security.cert.X509Certificate
import java.time.Instant
import java.time.ZoneId
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter

private val log = KotlinLogging.logger {}

class NinResolver(
    private val tokenValidator: HelseIdTokenValidator = HelseIdTokenValidator(),
    private val ocspStatusService: OcspStatusService = OcspStatusService(
        HttpClientUtil.client,
        KeyStoreManager(*config().signering.toTypedArray())
    )
) {
    fun resolve(token: String, messageGenerationDate: Instant): Either<VerificationError, String?> {
        return tokenValidator.getValidatedNin(token, messageGenerationDate)
    }

    suspend fun resolve(document: Document, certificate: X509Certificate): Either<VerificationError, String?> = either {
        val token = tokenValidator.getHelseIdTokenFromDocument(document).bind()

        val nin = token?.let {
            val date = parseDateOrThrow(extractGeneratedDate(document).bind()).bind()
            tokenValidator.getValidatedNin(it, date).bind()
        }

        nin ?: ocspStatusService.getOCSPStatus(certificate).bind().nin
    }

    private fun extractGeneratedDate(document: Document): Either<VerificationError, String?> =
        Either.catch {
            val ns = msgHeadNamespaceContext.getNamespaceURI("mh")
            ns?.let { document.getElementsByTagNameNS(it, "GenDate").item(0)?.textContent }
        }.mapLeft { VerificationError.HelseId(it.message ?: "Failed to extract GenDate", it) }

    private fun parseDateOrThrow(date: String?): Either<VerificationError, Instant> = either {
        ensureNotNull(date) { VerificationError.HelseId("GenDate element missing or empty in document") }
        log.debug { "Timestamp string to be parsed: <$date>" }
        Either.catch { ZonedDateTime.parse(date).toInstant() }.fold(
            ifLeft = {
                Either.catch {
                    java.time.LocalDateTime.parse(date, DateTimeFormatter.ISO_LOCAL_DATE_TIME)
                        .atZone(ZoneId.of("Europe/Oslo"))
                        .toInstant()
                }.mapLeft { VerificationError.HelseId(it.message ?: "Invalid GenDate", it) }
            },
            ifRight = { Either.Right(it) }
        ).bind()
    }
}
