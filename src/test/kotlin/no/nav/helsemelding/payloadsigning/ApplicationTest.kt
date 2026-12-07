package no.nav.helsemelding.payloadsigning

import com.nimbusds.jwt.SignedJWT
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.ktor.client.HttpClient
import io.ktor.client.call.body
import io.ktor.client.plugins.contentnegotiation.ContentNegotiation
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.http.ContentType.Application.Json
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.auth.authenticate
import io.ktor.server.config.MapApplicationConfig
import io.ktor.server.testing.testApplication
import io.micrometer.prometheus.PrometheusConfig
import io.micrometer.prometheus.PrometheusMeterRegistry
import io.mockk.mockk
import no.nav.helsemelding.payloadsigning.keystore.KeyStoreManager
import no.nav.helsemelding.payloadsigning.model.Direction
import no.nav.helsemelding.payloadsigning.model.PayloadRequest
import no.nav.helsemelding.payloadsigning.model.PayloadResponse
import no.nav.helsemelding.payloadsigning.plugin.configureAuthentication
import no.nav.helsemelding.payloadsigning.plugin.externalRoutes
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
import no.nav.security.mock.oauth2.MockOAuth2Server
import org.w3c.dom.Document
import java.io.InputStream
import javax.xml.parsers.DocumentBuilderFactory

class ApplicationTest : StringSpec({

    lateinit var mockOAuth2Server: MockOAuth2Server

    val validAudience = config().azureAuth.appScope.value
    val invalidAudience = "api://dev-gcp.helsemelding.some-other-service/.default"

    val getToken: (String) -> SignedJWT = { audience: String ->
        mockOAuth2Server.issueToken(
            issuerId = config().azureAuth.issuer.value,
            audience = audience,
            subject = "testUser"
        )
    }

    beforeSpec {
        mockOAuth2Server = MockOAuth2Server().also { it.start(port = 3344) }
    }

    afterSpec {
        mockOAuth2Server.shutdown()
    }

    "Root endpoint should return OK" {
        val mockProcessingService = mockk<ProcessingService>()
        withExternalRoutes(mockProcessingService) { client ->

            client.get("/").apply {
                status shouldBe HttpStatusCode.OK
            }
        }
    }

    "Root endpoint should return OK with authentication" {
        val mockProcessingService = mockk<ProcessingService>()

        withExternalRoutes(mockProcessingService) { client ->
            client.get("/") {
                header(
                    "Authorization",
                    "Bearer ${getToken(validAudience).serialize()}"
                )
            }.apply {
                status shouldBe HttpStatusCode.OK
            }
        }
    }

    "Root endpoint should return Unauthorised if access token is missing" {
        val mockProcessingService = mockk<ProcessingService>()

        withExternalRoutes(mockProcessingService, useAuthentication = true) { client ->
            client.get("/").apply {
                status shouldBe HttpStatusCode.Unauthorized
            }
        }
    }

    "Root endpoint should return Unauthorised if access token is invalid" {
        val mockProcessingService = mockk<ProcessingService>()

        withExternalRoutes(mockProcessingService, useAuthentication = true) { client ->
            client.get("/") {
                header(
                    "Authorization",
                    "Bearer ${getToken(invalidAudience).serialize()}"
                )
            }.apply {
                status shouldBe HttpStatusCode.Unauthorized
            }
        }
    }

    "POST /payload should process incoming messages" {
        val meterRegistry = PrometheusMeterRegistry(PrometheusConfig.DEFAULT)
        withTestApplication(meterRegistry) { client ->
            // Prepare unsigned XML message
            val unsignedMessageBytes = this::class.java.classLoader.getResourceAsStream("test.xml")!!.readBytes()
            val unsignedDocument = createDocument(unsignedMessageBytes.inputStream())
            unsignedDocument.getElementsByTagName("Signature").length shouldBe 0

            // Send POST request to /payload
            val request = PayloadRequest(
                direction = Direction.OUT,
                bytes = unsignedMessageBytes
            )
            val response = client.post("/payload") {
                contentType(Json)
                setBody(request)
                header("Authorization", "Bearer ${getToken(validAudience).serialize()}")
            }
            response.status shouldBe HttpStatusCode.OK

            // Verify that message is signed now
            val payloadResponse = response.body<PayloadResponse>()
            val signedDocument = createDocument(payloadResponse.bytes.inputStream())
            signedDocument.getElementsByTagName("Signature").length shouldBe 1
        }
    }
}) {
    companion object {
        fun createDocument(inputStream: InputStream): Document {
            val documentBuilderFactory = DocumentBuilderFactory.newInstance()
            documentBuilderFactory.isNamespaceAware = true
            return documentBuilderFactory.newDocumentBuilder().parse(inputStream)
        }
    }
}

fun withExternalRoutes(
    processingService: ProcessingService,
    useAuthentication: Boolean = false,
    block: suspend (HttpClient) -> Unit
) {
    testApplication {
        install(io.ktor.server.plugins.contentnegotiation.ContentNegotiation) { json() }
        if (useAuthentication) {
            application { configureAuthentication() }
        }
        routing {
            if (useAuthentication) {
                authenticate(config().azureAuth.issuer.value) {
                    externalRoutes(processingService)
                }
            } else {
                externalRoutes(processingService)
            }
        }
        val client = createClient {
            install(ContentNegotiation) { json() }
        }
        block(client)
    }
}

fun withTestApplication(
    meterRegistry: PrometheusMeterRegistry,
    block: suspend (HttpClient) -> Unit
) {
    testApplication {
        val keyStoreManager = KeyStoreManager(*config().keyStore.toTypedArray())
        val signingService = SigningService(keyStoreManager)
        val certificateAuthorities = config().certificateAuthorities
        val certificateValidator = CertificateValidator(
            crlChecker = CRLChecker(
                crlRetriever = CRLRetriever(
                    httpClient = client,
                    issuerList = certificateAuthorities.filter { it.crlUrl != null }.associate { it.dn to it.crlUrl!! }
                )
            )
        )

        val helseIdTokenValidator = HelseIdTokenValidator()
        val businessPolicies = BusinessCertificatePolicies(config().businessCertificatePolicyOids)
        val dnSearchOrder = config().organizationNumberDnSearchOrder
        val ocspStatusService = OcspStatusService(
            client, keyStoreManager, certificateAuthorities, businessPolicies, config().seid2OrganizationIdentifierOid, dnSearchOrder
        )
        val verifySignatureService = VerifySignatureService(
            certificateValidator,
            ninResolver = NinResolver(helseIdTokenValidator, ocspStatusService),
            businessPolicies = businessPolicies,
            organizationNumberDnSearchOrder = dnSearchOrder
        )
        val processingService = ProcessingService(signingService, verifySignatureService)

        environment {
            config = MapApplicationConfig(
                "azureAuth.issuer" to config().azureAuth.issuer.value,
                "azureAuth.azureWellKnownUrl" to config().azureAuth.azureWellKnownUrl.value,
                "azureAuth.acceptedAudience" to config().azureAuth.acceptedAudience.value,
                "azureAuth.appScope" to config().azureAuth.appScope.value
            )
        }
        application(payloadProcessingModule(processingService, meterRegistry, helseIdConnectionCheck = {}))
        val client = createClient {
            install(ContentNegotiation) { json() }
        }
        block(client)
    }
}
