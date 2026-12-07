package no.nav.helsemelding.payloadsigning.verify.ocspstatus

import arrow.core.Either
import io.kotest.assertions.arrow.core.shouldBeLeft
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.ktor.client.HttpClient
import io.ktor.client.engine.HttpClientEngineBase
import io.ktor.client.engine.HttpClientEngineConfig
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.mockk.every
import io.mockk.mockk
import io.mockk.spyk
import io.mockk.verify
import kotlinx.coroutines.CancellationException
import no.nav.helsemelding.payloadsigning.config
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.testutils.testBusinessPolicies
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers
import org.bouncycastle.asn1.ocsp.OCSPResponseStatus
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.ocsp.BasicOCSPResp
import org.bouncycastle.cert.ocsp.OCSPException
import org.bouncycastle.cert.ocsp.OCSPResp
import org.bouncycastle.cert.ocsp.SingleResp
import java.io.IOException
import java.security.cert.X509Certificate
import javax.security.auth.x500.X500Principal

class OcspStatusServiceSpec : StringSpec({
    fun serviceWith(client: HttpClient) = OcspStatusService(
        client, mockk(), emptyList(), testBusinessPolicies, config().seid2OrganizationIdentifierOid,
        config().organizationNumberDnSearchOrder, trustStore = mockk()
    )
    val service = serviceWith(mockk())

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
            every { responses } returns arrayOf(singleResponse)
            every { getExtension(ssnPolicyID) } returns Extension(ssnPolicyID, false, DEROctetString("12345678901".toByteArray()))
        }

        getSSN(basicResponse) shouldBe Either.Right("12345678901")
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
        val basicResponse = mockk<BasicOCSPResp> {
            every { responses } returns arrayOf(singleResponse)
        }

        getSSN(basicResponse).shouldBeLeft(VerificationError.OcspValidation("Failed to extract SSN", cause))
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
