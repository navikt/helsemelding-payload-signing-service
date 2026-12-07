package no.nav.helsemelding.payloadsigning

import arrow.continuations.SuspendApp
import arrow.continuations.ktor.server
import arrow.core.raise.result
import arrow.fx.coroutines.resourceScope
import io.github.oshai.kotlinlogging.KotlinLogging
import io.ktor.server.application.Application
import io.ktor.server.netty.Netty
import io.ktor.utils.io.CancellationException
import io.micrometer.prometheus.PrometheusMeterRegistry
import kotlinx.coroutines.awaitCancellation
import no.nav.helsemelding.payloadsigning.keystore.KeyStoreManager
import no.nav.helsemelding.payloadsigning.plugin.configureAuthentication
import no.nav.helsemelding.payloadsigning.plugin.configureMetrics
import no.nav.helsemelding.payloadsigning.plugin.configureRoutes
import no.nav.helsemelding.payloadsigning.plugin.installContentNegotiation
import no.nav.helsemelding.payloadsigning.service.ProcessingService
import no.nav.helsemelding.payloadsigning.service.SigningService
import no.nav.helsemelding.payloadsigning.service.VerifySignatureService
import no.nav.helsemelding.payloadsigning.verify.helseid.HelseIdTokenValidator
import no.nav.helsemelding.payloadsigning.verify.helseid.NinResolver
import no.nav.helsemelding.payloadsigning.verify.ocspstatus.BusinessCertificatePolicies
import no.nav.helsemelding.payloadsigning.verify.ocspstatus.OcspStatusService
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.CRLChecker
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.CRLRetriever
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.CertificateValidator

private val log = KotlinLogging.logger {}

fun main() = SuspendApp {
    result {
        resourceScope {
            val deps = dependencies()

            val keyStoreManager = KeyStoreManager(*config().keyStore.toTypedArray())
            val signingService = SigningService(keyStoreManager)
            val certificateAuthorities = config().certificateAuthorities
            val businessPolicies = BusinessCertificatePolicies(config().businessCertificatePolicyOids)
            val dnSearchOrder = config().organizationNumberDnSearchOrder
            val certificateValidator = CertificateValidator(
                crlChecker = CRLChecker(
                    crlRetriever = CRLRetriever(
                        httpClient = deps.verificationHttpClient,
                        issuerList = certificateAuthorities.filter { it.crlUrl != null }.associate { it.dn to it.crlUrl!! }
                    )
                )
            )

            val helseIdTokenValidator = HelseIdTokenValidator()
            val ocspStatusService = OcspStatusService(
                deps.verificationHttpClient,
                keyStoreManager,
                certificateAuthorities,
                businessPolicies,
                config().seid2OrganizationIdentifierOid,
                dnSearchOrder
            )
            val verifySignatureService = VerifySignatureService(
                certificateValidator,
                ninResolver = NinResolver(helseIdTokenValidator, ocspStatusService),
                businessPolicies = businessPolicies,
                organizationNumberDnSearchOrder = dnSearchOrder
            )
            val processingService = ProcessingService(signingService, verifySignatureService)

            server(
                Netty,
                port = config().server.port.value,
                preWait = config().server.preWait,
                module = payloadProcessingModule(
                    processingService,
                    deps.meterRegistry,
                    { helseIdTokenValidator.checkJwksConnection() }
                )
            )

            awaitCancellation()
        }
    }
        .onFailure { error -> if (error !is CancellationException) logError(error) }
}

internal fun payloadProcessingModule(
    processingService: ProcessingService,
    meterRegistry: PrometheusMeterRegistry,
    helseIdConnectionCheck: () -> Unit
): Application.() -> Unit {
    return {
        installContentNegotiation()
        configureAuthentication()
        configureMetrics(meterRegistry)
        configureRoutes(processingService, meterRegistry, helseIdConnectionCheck)
    }
}

private fun logError(t: Throwable) =
    log.error { "Shutdown Helsemelding payload signing service due to: ${t.stackTraceToString()}" }
