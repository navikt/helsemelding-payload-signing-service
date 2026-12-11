package no.nav.helsemelding.payloadsigning.verify.ocspstatus

import arrow.core.Either
import io.kotest.assertions.arrow.core.shouldBeLeft
import io.kotest.assertions.arrow.core.shouldBeRight
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.ktor.client.HttpClient
import io.ktor.client.engine.HttpClientEngineBase
import io.ktor.client.engine.HttpClientEngineConfig
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.spyk
import io.mockk.verify
import kotlinx.coroutines.CancellationException
import no.nav.helsemelding.payloadsigning.keystore.KeyStoreManager
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.testutils.NAV_TEST_BUSINESS_POLICY_OID
import no.nav.helsemelding.payloadsigning.verify.testutils.testKeystore
import no.nav.helsemelding.payloadsigning.verify.testutils.testMetadataReader
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.CertificateAuthority
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.testutils.CRLTestFactory
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers
import org.bouncycastle.asn1.ocsp.OCSPResponseStatus
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.CertificatePolicies
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.Extensions
import org.bouncycastle.asn1.x509.PolicyInformation
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.ocsp.BasicOCSPResp
import org.bouncycastle.cert.ocsp.OCSPException
import org.bouncycastle.cert.ocsp.OCSPReq
import org.bouncycastle.cert.ocsp.OCSPResp
import org.bouncycastle.cert.ocsp.OCSPRespBuilder
import org.bouncycastle.cert.ocsp.SingleResp
import org.bouncycastle.cert.ocsp.jcajce.JcaBasicOCSPRespBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder
import java.io.IOException
import java.math.BigInteger
import java.security.KeyPair
import java.security.cert.X509Certificate
import java.util.Date
import javax.security.auth.x500.X500Principal
import org.bouncycastle.cert.ocsp.CertificateStatus as OcspCertificateStatus

class OcspStatusServiceSpec : StringSpec({
    fun serviceWith(client: HttpClient) = OcspStatusService(client, mockk(), emptyList(), testMetadataReader(), trustStore = mockk())
    val service = serviceWith(mockk())

    val issuerCertificate by lazy { testKeystore.getCertificate("navtest-ca") }
    val endpoint = "http://localhost/ocsp"
    val metadataReader = testMetadataReader()

    fun authority(url: String) = CertificateAuthority(dn = issuerCertificate.subjectX500Principal.name, ocspUrl = url)

    fun requestService(
        keys: KeyStoreManager = testKeystore,
        authorities: List<CertificateAuthority> = listOf(authority(endpoint))
    ): OcspStatusService {
        val trustStore = mockk<KeyStoreManager> {
            every { aliasSequence() } returns sequenceOf("navtest-ca")
            every { getCertificate("navtest-ca") } returns issuerCertificate
        }
        return spyk(OcspStatusService(mockk(), keys, authorities, metadataReader, trustStore))
    }

    fun subjectCertificate(policyOid: String? = null): X509Certificate = mockk {
        every { issuerX500Principal } returns issuerCertificate.subjectX500Principal
        every { serialNumber } returns BigInteger.valueOf(101)
        every { subjectX500Principal } returns X500Principal("CN=Test subject")
        every { notBefore } returns Date(0)
        every { notAfter } returns Date(1_000)
        every { getExtensionValue(Extension.authorityInfoAccess.id) } returns null
        every { getExtensionValue(Extension.certificatePolicies.id) } returns policyOid?.let {
            DEROctetString(CertificatePolicies(PolicyInformation(ASN1ObjectIdentifier(it))).encoded).encoded
        }
    }

    suspend fun sendSignedRequest(subject: X509Certificate): Pair<OCSPReq, Either<VerificationError, CertificateInfo>> {
        val service = requestService()
        val bytes = io.mockk.slot<ByteArray>()
        coEvery { service.postOCSPRequest(endpoint, capture(bytes)) } coAnswers {
            val nonce = OCSPReq(bytes.captured).getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce)
            val entry = mockk<SingleResp> {
                every { getExtension(ssnPolicyID) } returns null
                every { certStatus } returns null
            }
            val basic = mockk<BasicOCSPResp> {
                every { getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce) } returns nonce
                every { getExtension(ssnPolicyID) } returns null
                every { certs } returns emptyArray()
                every { isSignatureValid(any()) } returns true
                every { responses } returns arrayOf(entry)
            }
            Either.Right(
                mockk<OCSPResp> {
                    every { status } returns OCSPResponseStatus.SUCCESSFUL
                    every { responseObject } returns basic
                }
            )
        }
        val classified = metadataReader.classify(subject).shouldBeRight()
        val result = service.getOCSPStatusFor(classified)
        return OCSPReq(bytes.captured) to result
    }

    fun assertSignedRequest(request: OCSPReq, subject: X509Certificate) {
        val signingCertificate = testKeystore.getKeyForIssuer(issuerCertificate.issuerX500Principal).second
        val id = request.requestList.single().certID
        id.serialNumber shouldBe subject.serialNumber
        id.matchesIssuer(X509CertificateHolder(issuerCertificate.encoded), JcaDigestCalculatorProviderBuilder().build()) shouldBe true
        request.isSignatureValid(JcaContentVerifierProviderBuilder().build(signingCertificate)) shouldBe true
        request.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce).shouldNotBeNull()
        verify(exactly = 1) { subject.getExtensionValue(Extension.certificatePolicies.id) }
    }

    "signed OCSP request for a personal certificate asks for a national identity number and rejects a response without one" {
        val subject = subjectCertificate()
        val (request, result) = sendSignedRequest(subject)

        assertSignedRequest(request, subject)
        request.getExtension(ssnPolicyID).shouldNotBeNull()
        result.shouldBeLeft(VerificationError.OcspValidation("OCSP national identity number is blank"))
    }

    "signed OCSP request for a business certificate does not ask for a national identity number and accepts a response without one" {
        val subject = subjectCertificate(NAV_TEST_BUSINESS_POLICY_OID)
        val (request, result) = sendSignedRequest(subject)

        assertSignedRequest(request, subject)
        request.getExtension(ssnPolicyID).shouldBeNull()
        result.shouldBeRight().nin shouldBe ""
    }

    "signing key lookup failure retains its cause and takes priority over a missing endpoint" {
        val cause = IllegalStateException("No request signing key")
        val keys = spyk(testKeystore)
        every { keys.getKeyForIssuer(issuerCertificate.issuerX500Principal) } throws cause
        val service = requestService(keys, authorities = emptyList())

        service.getOCSPStatus(subjectCertificate())
            .shouldBeLeft(VerificationError.OcspValidation("Failed to create OCSP request", cause))

        coVerify(exactly = 0) { service.postOCSPRequest(any(), any()) }
    }

    "missing OCSP endpoint returns the configured-authority error without posting" {
        val service = requestService(authorities = emptyList())
        val issuer = issuerCertificate.subjectX500Principal.name

        service.getOCSPStatus(subjectCertificate())
            .shouldBeLeft(VerificationError.OcspValidation("$issuer not found in CA-list config."))
        coVerify(exactly = 0) { service.postOCSPRequest(any(), any()) }
    }

    "the first matching authority receives the request without scanning later invalid DNs" {
        val alternate = "$endpoint/alternate"
        val authorities = listOf(authority(endpoint), authority(alternate), authority(alternate).copy(dn = "invalid"))
        val service = requestService(authorities = authorities)
        val failure = VerificationError.OcspUnavailable("Stopped after POST")
        coEvery { service.postOCSPRequest(endpoint, any()) } returns Either.Left(failure)

        service.getOCSPStatus(subjectCertificate()).shouldBeLeft(failure)
        coVerify(exactly = 1) { service.postOCSPRequest(endpoint, any()) }
        coVerify(exactly = 0) { service.postOCSPRequest(alternate, any()) }
    }

    "authority information access read failure keeps its cause and stops before POST" {
        val service = requestService()
        val subject = subjectCertificate()
        val cause = IllegalStateException("Unreadable authority information access")
        every { subject.getExtensionValue(Extension.authorityInfoAccess.id) } throws cause

        service.getOCSPStatus(subject).shouldBeLeft(VerificationError.OcspValidation("Failed to create OCSP request", cause))
        coVerify(exactly = 0) { service.postOCSPRequest(any(), any()) }
    }

    "uses the truststore issuer for the request and the embedded responder key for the response" {
        val service = requestService()
        val subject = subjectCertificate()
        val issuerKeys = KeyPair(issuerCertificate.publicKey, testKeystore.getKey("navtest-ca"))
        val responderKeys = CRLTestFactory.generateKeyPair()
        val responder = CRLTestFactory.generateLeafCertificate(
            issuer = X500Name.getInstance(issuerCertificate.subjectX500Principal.encoded),
            subject = X500Name("CN=Test OCSP Responder"),
            serialNumber = BigInteger.TWO,
            caKeyPair = issuerKeys,
            subjectKeyPair = responderKeys
        )
        val pid = "01010112345"
        coEvery { service.postOCSPRequest(endpoint, any()) } coAnswers {
            val request = OCSPReq(secondArg<ByteArray>())
            val id = request.requestList.single().certID
            id.matchesIssuer(X509CertificateHolder(issuerCertificate.encoded), JcaDigestCalculatorProviderBuilder().build()) shouldBe true
            val nonce = request.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce)
            val identity = Extension(ssnPolicyID, false, DEROctetString(pid.toByteArray()))
            val reply = JcaBasicOCSPRespBuilder(responder.subjectX500Principal)
                .addResponse(id, OcspCertificateStatus.GOOD)
                .setResponseExtensions(Extensions(arrayOf(nonce, identity)))
                .build(
                    JcaContentSignerBuilder("SHA256withRSA").build(responderKeys.private),
                    arrayOf(X509CertificateHolder(responder.encoded)),
                    Date()
                )
            Either.Right(OCSPRespBuilder().build(OCSPRespBuilder.SUCCESSFUL, reply))
        }

        val report = service.getOCSPStatus(subject).shouldBeRight()
        report.nin shouldBe pid
        report.status shouldBe CertificateStatus.OK
    }

    "invalid nonce stops before response signature validation" {
        val requestNonce = Extension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce, false, DEROctetString(byteArrayOf(1)))
        val responseNonce = Extension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce, false, DEROctetString(byteArrayOf(2)))
        val basicResponse = mockk<BasicOCSPResp> {
            every { getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce) } returns responseNonce
        }
        val response = mockk<OCSPResp> {
            every { status } returns OCSPResponseStatus.SUCCESSFUL
            every { responseObject } returns basicResponse
        }

        service.validateOcspResponse(response, requestNonce, mockk())
            .shouldBeLeft(VerificationError.OcspValidation("OCSP response nonce failed to validate"))
        verify(exactly = 0) { basicResponse.certs }
    }

    "only a single status entry is accepted after the response signature is checked" {
        val nonce = Extension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce, false, DEROctetString(byteArrayOf(1)))
        val entry = mockk<SingleResp>()
        val basicResponse = mockk<BasicOCSPResp> {
            every { getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce) } returns nonce
            every { certs } returns emptyArray()
            every { isSignatureValid(any()) } returns true
        }
        val response = mockk<OCSPResp> {
            every { status } returns OCSPResponseStatus.SUCCESSFUL
            every { responseObject } returns basicResponse
        }

        for (entries in listOf(emptyArray(), arrayOf(entry, entry))) {
            every { basicResponse.responses } returns entries
            service.validateOcspResponse(response, nonce, issuerCertificate)
                .shouldBeLeft(VerificationError.OcspValidation("OCSP response included wrong number of status, expected one"))
        }
        every { basicResponse.responses } returns arrayOf(entry)
        service.validateOcspResponse(response, nonce, issuerCertificate).shouldBeRight(ValidatedOcspResponse(basicResponse, entry))
        verify(exactly = 3) { basicResponse.isSignatureValid(any()) }
    }

    "signature rejection and verification exceptions share the outer error but retain different causes" {
        val nonce = Extension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce, false, DEROctetString(byteArrayOf(1)))
        val basicResponse = mockk<BasicOCSPResp> {
            every { getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce) } returns nonce
            every { certs } returns emptyArray()
            every { isSignatureValid(any()) } returns false
        }
        val response = mockk<OCSPResp> {
            every { status } returns OCSPResponseStatus.SUCCESSFUL
            every { responseObject } returns basicResponse
        }
        val invalid = service.validateOcspResponse(response, nonce, issuerCertificate)
            .shouldBeLeft().shouldBeInstanceOf<VerificationError.OcspValidation>()
        invalid.description shouldBe "OCSP response validation failed"
        invalid.cause.shouldBeInstanceOf<IllegalStateException>().message shouldBe "OCSP response failed to verify"

        val cause = OCSPException("Signature could not be read")
        every { basicResponse.isSignatureValid(any()) } throws cause
        service.validateOcspResponse(response, nonce, issuerCertificate)
            .shouldBeLeft(VerificationError.OcspValidation("OCSP response validation failed", cause))
        verify(exactly = 0) { basicResponse.responses }

        every { basicResponse.certs } throws cause
        service.validateOcspResponse(response, nonce, issuerCertificate)
            .shouldBeLeft(VerificationError.OcspUnavailable("Signature could not be read", cause))
    }

    "blank personal identity is a validation failure" {
        service.validateNin(" \t").shouldBeLeft(VerificationError.OcspValidation("OCSP national identity number is blank"))
    }

    "unexpected responder provider retains the outer validation message and inner reason" {
        val nonce = Extension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce, false, DEROctetString(byteArrayOf(1)))
        val holder = mockk<X509CertificateHolder> {
            every { issuer } returns X500Name("CN=Unexpected CA")
        }
        val basicResponse = mockk<BasicOCSPResp> {
            every { getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce) } returns nonce
            every { certs } returns arrayOf(holder)
        }
        val response = mockk<OCSPResp> {
            every { status } returns OCSPResponseStatus.SUCCESSFUL
            every { responseObject } returns basicResponse
        }
        val certificate = mockk<X509Certificate> {
            every { subjectX500Principal } returns X500Principal("CN=Expected CA")
        }

        val failure = service.validateOcspResponse(response, nonce, certificate).shouldBeLeft()
            .shouldBeInstanceOf<VerificationError.OcspValidation>()
        failure.description shouldBe "OCSP response validation failed"
        failure.cause?.message shouldBe "OCSP response received from unexpected provider: CN=Unexpected CA"
    }

    "OCSP decoding exceptions remain distinct from unexpected response types" {
        val decodingFailure = OCSPException("Cannot decode")
        val response = mockk<OCSPResp> {
            every { status } returns OCSPResponseStatus.SUCCESSFUL
            every { responseObject } throws decodingFailure
        }
        val failure = service.validateOcspResponse(response, null, mockk()).shouldBeLeft()
            .shouldBeInstanceOf<VerificationError.OcspValidation>()
        failure shouldBe VerificationError.OcspValidation("Failed to create OCSP response", decodingFailure)

        every { response.responseObject } returns "unexpected"
        service.validateOcspResponse(response, null, mockk()).shouldBeLeft()
            .shouldBeInstanceOf<VerificationError.OcspUnavailable>()
    }

    "missing single response identity extension falls back to the basic response" {
        val singleResponse = mockk<SingleResp> {
            every { getExtension(ssnPolicyID) } returns null
        }
        val basicResponse = mockk<BasicOCSPResp> {
            every { getExtension(ssnPolicyID) } returns Extension(ssnPolicyID, false, DEROctetString("12345678901".toByteArray()))
        }

        getSSN(ValidatedOcspResponse(basicResponse, singleResponse)) shouldBe Either.Right("12345678901")
    }

    "identity extraction IO failure does not fall back to a second identity lookup" {
        val cause = IOException("Cannot decode identity extension")
        val octets = mockk<ASN1OctetString> {
            every { encoded } throws cause
        }
        val extension = mockk<Extension> {
            every { extnValue } returns octets
        }
        val singleResponse = mockk<SingleResp> {
            every { getExtension(ssnPolicyID) } returns extension
        }
        val basicResponse = mockk<BasicOCSPResp>()

        getSSN(ValidatedOcspResponse(basicResponse, singleResponse))
            .shouldBeLeft(VerificationError.OcspValidation("Failed to extract SSN", cause))
        verify(exactly = 0) { basicResponse.getExtension(ssnPolicyID) }
    }

    "OCSP transport IO failure is unavailable" {
        val cause = IOException("Disconnected")
        val client = failingClient(cause)
        try {
            val transportService = spyk(serviceWith(client))
            val failure = transportService.postOCSPRequest("http://localhost/ocsp", byteArrayOf())
                .shouldBeLeft()
                .shouldBeInstanceOf<VerificationError.OcspUnavailable>()
            failure.description shouldBe "Failed to create OCSP response"
            failure.cause.shouldBeInstanceOf<IOException>().message shouldBe cause.message
        } finally {
            client.close()
        }
    }

    "OCSP transport cancellation escapes the typed error channel" {
        val client = failingClient(CancellationException("Cancelled"))
        try {
            val transportService = spyk(serviceWith(client))
            shouldThrow<CancellationException> {
                transportService.postOCSPRequest("http://localhost/ocsp", byteArrayOf())
            }
        } finally {
            client.close()
        }
    }

    "unexpected OCSP transport failure remains unavailable" {
        val cause = IllegalStateException("Transport failed")
        val client = failingClient(cause)
        try {
            val transportService = spyk(serviceWith(client))
            val failure = transportService.postOCSPRequest("http://localhost/ocsp", byteArrayOf())
                .shouldBeLeft()
                .shouldBeInstanceOf<VerificationError.OcspUnavailable>()
            failure.description shouldBe "Unknown error during OCSP request. The OCSP endpoint may be down"
            failure.cause.shouldBeInstanceOf<IllegalStateException>().message shouldBe cause.message
        } finally {
            client.close()
        }
    }
})

private fun failingClient(failure: Exception): HttpClient = HttpClient(
    object : HttpClientEngineBase("ocsp-test") {
        override val config = HttpClientEngineConfig()

        @OptIn(io.ktor.utils.io.InternalAPI::class)
        override suspend fun execute(data: HttpRequestData): HttpResponseData = throw failure
    }
)
