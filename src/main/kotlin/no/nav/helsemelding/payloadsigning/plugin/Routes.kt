package no.nav.helsemelding.payloadsigning.plugin

import arrow.core.Either
import arrow.core.getOrElse
import io.github.oshai.kotlinlogging.KotlinLogging
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.Application
import io.ktor.server.auth.authenticate
import io.ktor.server.request.receive
import io.ktor.server.response.respond
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.micrometer.prometheus.PrometheusMeterRegistry
import kotlinx.serialization.Serializable
import no.nav.helsemelding.payloadsigning.config
import no.nav.helsemelding.payloadsigning.model.PayloadRequest
import no.nav.helsemelding.payloadsigning.service.ProcessingError
import no.nav.helsemelding.payloadsigning.service.ProcessingService
import no.nav.helsemelding.payloadsigning.verify.error.toPayloadError
import no.nav.helsemelding.payloadsigning.verify.model.model.IncomingPayloadResponse

private val log = KotlinLogging.logger {}

@Serializable
data class ErrorResponse(val error: String)

fun Application.configureRoutes(
    processingService: ProcessingService,
    registry: PrometheusMeterRegistry,
    helseIdConnectionCheck: () -> Unit
) {
    routing {
        internalRoutes(registry, helseIdConnectionCheck)

        authenticate(config().azureAuth.issuer.value) {
            externalRoutes(processingService)
        }
    }
}

fun Route.internalRoutes(
    registry: PrometheusMeterRegistry,
    helseIdConnectionCheck: () -> Unit
) {
    get("/prometheus") {
        call.respond(registry.scrape())
    }
    route("/internal") {
        get("/health/liveness") {
            call.respondText("I'm alive! :)")
        }
        get("/health/readiness") {
            call.respondText("I'm ready! :)")
        }
        get("/status/helseid") {
            Either.catch { helseIdConnectionCheck() }.fold(
                ifLeft = {
                    log.warn { "HelseID JWKS connection check failed" }
                    call.respondText(
                        text = "HelseID JWKS is unavailable",
                        status = HttpStatusCode.ServiceUnavailable
                    )
                },
                ifRight = { call.respondText("HelseID JWKS is reachable") }
            )
        }
    }
}

fun Route.externalRoutes(processingService: ProcessingService) {
    get("/") {
        call.respondText("Payload Processing Service is online")
    }

    postPayload(processingService)
    postVerifySignature(processingService)
}

fun Route.postPayload(processingService: ProcessingService) = post("/payload") {
    val request = call.receive<PayloadRequest>()
    log.debug { "PayloadRequest request received" }

    val (status, body) =
        processingService.processOutgoing(request)
            .onLeft { log.error { "POSTing payload failed: $it" } }
            .map { HttpStatusCode.OK to it }
            .mapLeft(ProcessingError::toHttpResponse)
            .getOrElse { it }

    call.respond(status, body)
}

fun Route.postVerifySignature(processingService: ProcessingService) = post("/verify") {
    val request = call.receive<PayloadRequest>()
    log.debug { "PayloadRequest request received" }

    processingService.processIncoming(request).fold(
        ifLeft = { verificationError ->
            log.warn { "Payload verification failed: ${verificationError::class.simpleName}" }
            call.respond(
                HttpStatusCode.BadRequest,
                IncomingPayloadResponse(error = verificationError.toPayloadError())
            )
        },
        ifRight = { response -> call.respond(HttpStatusCode.OK, response) }
    )
}

private fun ProcessingError.toHttpResponse(): Pair<HttpStatusCode, ErrorResponse> =
    when (this) {
        is ProcessingError.InvalidRequest ->
            HttpStatusCode.BadRequest to ErrorResponse(message)

        is ProcessingError.XmlParseFailed ->
            HttpStatusCode.BadRequest to ErrorResponse("Invalid XML payload")

        is ProcessingError.SigningFailed ->
            HttpStatusCode.UnprocessableEntity to ErrorResponse("Unable to sign payload")
    }
