package no.nav.helsemelding.payloadsigning.verify.helseid.util

import arrow.core.Either
import arrow.core.raise.either
import arrow.core.raise.ensureNotNull
import io.github.oshai.kotlinlogging.KotlinLogging
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import org.w3c.dom.Document
import java.time.Instant
import java.time.LocalDateTime
import java.time.ZoneId
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter

private val log = KotlinLogging.logger {}

internal object MsgHeadReader {
    private val tokenXPath = """
        /mh:MsgHead/mh:Document/mh:RefDoc
            [mh:MsgType/@V = 'A']
            [mh:MimeType/text() = 'application/jwt' or mh:MimeType/text() = 'application/json']
        /mh:Content/bas:Base64Container
    """.trimIndent()

    fun readToken(document: Document): Either<VerificationError, String?> = either {
        val nodes = XPathEvaluator.nodesAt(document, msgHeadNamespaceContext, tokenXPath).bind()
        when (nodes.size) {
            0 -> null
            1 -> XPathEvaluator.stringAt(nodes[0], msgHeadNamespaceContext, "text()").bind()
            else -> raise(VerificationError.HelseId("unable to determine which of the ${nodes.size} attachments that is HelseID-token"))
        }
    }

    fun readGenerationTime(document: Document): Either<VerificationError, Instant> = either {
        val date = Either.catch {
            val ns = msgHeadNamespaceContext.getNamespaceURI("mh")
            ns?.let { document.getElementsByTagNameNS(it, "GenDate").item(0)?.textContent }
        }.mapLeft { VerificationError.HelseId(it.message ?: "Failed to extract GenDate", it) }
            .bind()
        parseGenerationTime(date).bind()
    }

    private fun parseGenerationTime(date: String?): Either<VerificationError, Instant> = either {
        ensureNotNull(date) { VerificationError.HelseId("GenDate element missing or empty in document") }
        log.debug { "Timestamp string to be parsed: <$date>" }
        Either.catch { ZonedDateTime.parse(date).toInstant() }.fold(
            ifLeft = { parseLocalGenerationTime(date) },
            ifRight = { Either.Right(it) }
        ).bind()
    }

    private fun parseLocalGenerationTime(date: String): Either<VerificationError.HelseId, Instant> =
        Either.catch {
            LocalDateTime.parse(date, DateTimeFormatter.ISO_LOCAL_DATE_TIME)
                .atZone(ZoneId.of("Europe/Oslo"))
                .toInstant()
        }.mapLeft { VerificationError.HelseId(it.message ?: "Invalid GenDate", it) }
}
