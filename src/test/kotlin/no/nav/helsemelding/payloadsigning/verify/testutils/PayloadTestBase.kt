package no.nav.helsemelding.payloadsigning.verify.testutils

import arrow.core.Either
import arrow.core.getOrElse
import arrow.core.right
import com.nimbusds.jwt.SignedJWT
import io.kotest.core.spec.style.StringSpec
import io.ktor.client.HttpClient
import io.ktor.client.plugins.contentnegotiation.ContentNegotiation
import io.ktor.client.plugins.defaultRequest
import io.ktor.client.request.header
import io.ktor.http.ContentType
import io.ktor.http.contentType
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import io.micrometer.prometheus.PrometheusConfig
import io.micrometer.prometheus.PrometheusMeterRegistry
import io.mockk.coEvery
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.slot
import no.nav.helsemelding.payloadsigning.config
import no.nav.helsemelding.payloadsigning.keystore.KeyStoreManager
import no.nav.helsemelding.payloadsigning.model.Direction
import no.nav.helsemelding.payloadsigning.model.PayloadRequest
import no.nav.helsemelding.payloadsigning.payloadProcessingModule
import no.nav.helsemelding.payloadsigning.service.ProcessingService
import no.nav.helsemelding.payloadsigning.service.SigningService
import no.nav.helsemelding.payloadsigning.service.VerifySignatureService
import no.nav.helsemelding.payloadsigning.verify.crypto.SignatureValidator
import no.nav.helsemelding.payloadsigning.verify.helseid.NinResolver
import no.nav.helsemelding.payloadsigning.verify.model.model.Payload
import no.nav.helsemelding.payloadsigning.verify.ocspstatus.OcspStatusService
import no.nav.helsemelding.payloadsigning.verify.ocspstatus.ssnPolicyID
import no.nav.helsemelding.payloadsigning.verify.util.createDocument
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.CRLChecker
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.CertificateAuthority
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.CertificateValidator
import no.nav.security.mock.oauth2.MockOAuth2Server
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers.id_pkix_ocsp_nonce
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.Extensions
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.ocsp.BasicOCSPResp
import org.bouncycastle.cert.ocsp.CertificateID
import org.bouncycastle.cert.ocsp.CertificateStatus
import org.bouncycastle.cert.ocsp.OCSPReq
import org.bouncycastle.cert.ocsp.OCSPRespBuilder
import org.bouncycastle.cert.ocsp.jcajce.JcaBasicOCSPRespBuilder
import org.bouncycastle.cert.ocsp.jcajce.JcaCertificateID
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Date

val testKeystore = KeyStoreManager(*config().keyStore.toTypedArray())
val scope = config().azureAuth.appScope.value
const val AZURE_AD_AUTH = "AZURE_AD"

abstract class PayloadTestBase(body: PayloadTestBase.() -> Unit) : StringSpec() {

    internal val mockOAuth2Server = MockOAuth2Server()
    private val testCa = CertificateAuthority(
        dn = testKeystore.getCertificate("navtest-ca").subjectX500Principal.name,
        ocspUrl = "http://localhost:8080/ocsp"
    )

    init {
        beforeSpec {
            mockOAuth2Server.start(port = 3344)
        }
        body()
    }

    internal fun ApplicationTestBuilder.client(
        audience: String? = null,
        authenticated: Boolean = false
    ): HttpClient = createClient {
        install(ContentNegotiation) {
            json()
        }
        defaultRequest {
            when {
                audience != null -> header("Authorization", "Bearer ${token(audience).serialize()}")
                authenticated -> header("Authorization", "Bearer ${token().serialize()}")
            }
            contentType(ContentType.Application.Json)
        }
    }

    protected fun token(audience: String = scope): SignedJWT = mockOAuth2Server.issueToken(
        issuerId = AZURE_AD_AUTH,
        audience = audience,
        subject = "testUser"
    )

    internal fun <T> testApp(
        signatureValidator: SignatureValidator = SignatureValidator(),
        crlChecker: CRLChecker = mockk<CRLChecker>().also {
            coEvery { it.getCRLRevocationInfo(any(), any()) } returns Either.Right(Unit)
        },
        testBlock: suspend ApplicationTestBuilder.() -> T
    ) =
        testApplication {
            configureOcspStatusService()

            val keyStoreManager = KeyStoreManager(*config().keyStore.toTypedArray())
            val signingService = SigningService(keyStoreManager)
            val certificateValidator = CertificateValidator(crlChecker = crlChecker)
            val dnSearchOrder = config().organizationNumberDnSearchOrder
            val ocspService = OcspStatusService(
                client, keyStoreManager, listOf(testCa), testBusinessPolicies, config().seid2OrganizationIdentifierOid, dnSearchOrder
            )
            val ninResolver = NinResolver(ocspStatusService = ocspService)
            val verifySignatureService = VerifySignatureService(certificateValidator, signatureValidator, ninResolver, testBusinessPolicies, dnSearchOrder)
            val processingService = ProcessingService(signingService, verifySignatureService)

            val meterRegistry = PrometheusMeterRegistry(PrometheusConfig.DEFAULT)
            application(payloadProcessingModule(processingService, meterRegistry, helseIdConnectionCheck = {}))
            testBlock()
        }

    private fun createOCSPResp(
        responder: X509Certificate,
        ssn: String,
        pk: PrivateKey,
        asn1encodableNonce: ASN1Encodable
    ): BasicOCSPResp {
        val digCalcProv = JcaDigestCalculatorProviderBuilder().setProvider(BouncyCastleProvider()).build()
        return JcaBasicOCSPRespBuilder(
            responder.issuerX500Principal
        ).addResponse(
            JcaCertificateID(
                digCalcProv.get(
                    CertificateID.HASH_SHA1
                ),
                responder,
                responder.serialNumber
            ),
            CertificateStatus.GOOD
        ).setResponseExtensions(
            Extensions(
                listOf(
                    Extension(
                        id_pkix_ocsp_nonce,
                        false,
                        DEROctetString(asn1encodableNonce)
                    ),
                    Extension(
                        ssnPolicyID,
                        true,
                        ssn.toByteArray()
                    )
                ).toTypedArray()
            )
        ).build(
            JcaContentSignerBuilder(responder.sigAlgName).build(pk),
            arrayOf(X509CertificateHolder(responder.encoded)),
            Date.from(Instant.now())
        )
    }

    private fun configureOcspStatusService() {
        mockkConstructor(OcspStatusService::class, recordPrivateCalls = true, localToThread = false)
        val ocspRequestCaptureSlot = slot<ByteArray>()
        coEvery {
            anyConstructed<OcspStatusService>().postOCSPRequest(testCa.ocspUrl, capture(ocspRequestCaptureSlot))
        } coAnswers {
            OCSPRespBuilder().build(
                OCSPRespBuilder.SUCCESSFUL,
                createOCSPResp(
                    testKeystore.getCertificate("navtest-ca"),
                    "01010112345",
                    testKeystore.getKey("navtest-ca"),
                    OCSPReq(ocspRequestCaptureSlot.captured).getExtension(id_pkix_ocsp_nonce).parsedValue
                )
            ).right()
        }
    }

    internal fun baseRequest(bytes: ByteArray = Fixtures.validCopaymentRequest().bytes!!): PayloadRequest = PayloadRequest(
        direction = Direction.OUT,
        bytes = bytes
    )

    protected object Fixtures {

        private fun signedPayload(resource: String) = Payload(
            bytes = SigningService(testKeystore, "samhandler-2024").signXml(
                createDocument(
                    object {}::class.java.classLoader.getResource(resource)!!.openStream()
                )
            ).getOrElse { throw RuntimeException() }
                .asByteArray()
        )

        // TODO: Replace xml to something different
        fun validCopaymentRequest() = signedPayload("xml/egenandelforesporsel.xml")
        fun validCopaymentRequestHelseId() = signedPayload("helseid/xml/egenandelforesporsel-helseid-ok.xml")
        fun signingCertificate(): X509Certificate = createX509Certificate(signatureDetails().certificate)
    }
}

private fun signatureDetails() = SignatureDetails(
    certificate = testKeystore.getCertificate("samhandler-2024").encoded,
    signatureAlgorithm = "sha256WithRSAEncryption",
    hashFunction = ""
)

data class SignatureDetails(
    val certificate: ByteArray,
    val signatureAlgorithm: String,
    val hashFunction: String
)
