package no.nav.helsemelding.payloadsigning.verify

import arrow.core.Either
import com.nimbusds.jwt.SignedJWT
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.ktor.client.call.body
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import no.nav.helsemelding.payloadsigning.verify.crypto.SignatureValidator
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.error.toPayloadError
import no.nav.helsemelding.payloadsigning.verify.model.model.ErrorCode
import no.nav.helsemelding.payloadsigning.verify.model.model.IncomingPayloadResponse
import no.nav.helsemelding.payloadsigning.verify.model.model.PayloadError
import no.nav.helsemelding.payloadsigning.verify.ocspstatus.OcspStatusService
import no.nav.helsemelding.payloadsigning.verify.testutils.AZURE_AD_AUTH
import no.nav.helsemelding.payloadsigning.verify.testutils.PayloadTestBase
import no.nav.helsemelding.payloadsigning.verify.testutils.scope
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.CRLChecker

class VerifySignatureIntegrationSpec : PayloadTestBase({

    fun getToken(audience: String = scope): SignedJWT = mockOAuth2Server.issueToken(
        issuerId = AZURE_AD_AUTH,
        audience = audience,
        subject = "testUser"
    )

    afterSpec { mockOAuth2Server.shutdown() }

    "verification error mapping preserves descriptions and reserves UNKNOWN for unexpected errors" {
        listOf(
            VerificationError.Xml("Malformed XML") to ErrorCode.SIGNATURE_VERIFICATION_FAILURE,
            VerificationError.Signature("Invalid signature") to ErrorCode.SIGNATURE_VERIFICATION_FAILURE,
            VerificationError.Certificate("Invalid certificate") to ErrorCode.SIGNATURE_VERIFICATION_FAILURE,
            VerificationError.Crl("Invalid CRL") to ErrorCode.SIGNATURE_VERIFICATION_FAILURE,
            VerificationError.HelseId("Invalid token") to ErrorCode.SIGNATURE_VERIFICATION_FAILURE,
            VerificationError.OcspValidation("Invalid OCSP response") to ErrorCode.SIGNATURE_VERIFICATION_FAILURE,
            VerificationError.OcspUnavailable("OCSP unavailable") to ErrorCode.SIGNATURE_VERIFICATION_FAILURE,
            VerificationError.Unexpected("Unexpected failure") to ErrorCode.UNKNOWN
        ).forEach { (error, code) ->
            error.toPayloadError() shouldBe PayloadError(code, error.description)
        }
    }

    "Malformed incoming XML retains the parser description and UNKNOWN envelope" {
        testApp {
            val response = client(authenticated = true).post("/verify") {
                setBody(baseRequest(bytes = "<broken".toByteArray()))
            }
            response.status shouldBe HttpStatusCode.BadRequest
            response.contentType()?.withoutParameters() shouldBe ContentType.Application.Json
            with(response.body<IncomingPayloadResponse>()) {
                processedPayload.shouldBeNull()
                error.shouldNotBeNull {
                    code shouldBe ErrorCode.SIGNATURE_VERIFICATION_FAILURE
                    description shouldBe "XML document structures must start and end within the same entity."
                }
            }
        }
    }

    "Unavailable OCSP retains the UNKNOWN response envelope" {
        testApp {
            coEvery { anyConstructed<OcspStatusService>().postOCSPRequest(any(), any()) } returns
                Either.Left(VerificationError.OcspUnavailable("Failed to create OCSP response"))
            val response = client(authenticated = true).post("/verify") {
                setBody(baseRequest())
            }
            response.status shouldBe HttpStatusCode.BadRequest
            with(response.body<IncomingPayloadResponse>()) {
                processedPayload.shouldBeNull()
                error.shouldNotBeNull {
                    code shouldBe ErrorCode.SIGNATURE_VERIFICATION_FAILURE
                    description shouldBe "Failed to create OCSP response"
                }
            }
        }
    }

    "Payload endpoint with an auth token returns 200 OK" {
        testApp {
            val request = baseRequest()
            client(authenticated = true).post("/verify") {
                setBody(request)
            }.apply {
                status shouldBe HttpStatusCode.OK
                with(body<IncomingPayloadResponse>()) {
                    error.shouldBeNull()
                    processedPayload.shouldNotBeNull {
                        bytes shouldBe request.bytes
                        signedByPid shouldBe "01010112345"
                        signedByOrg.shouldBeNull()
                    }
                }
            }
        }
    }

    "Payload endpoint without an auth token returns 401 Unauthorized" {
        testApp {
            client(authenticated = false).post("/verify") {
                setBody(baseRequest())
            }.let { response ->
                response.status shouldBe HttpStatusCode.Unauthorized
                response.body<String>() shouldBe ""
            }
        }
    }

    "Payload endpoint with an incorrect audience returns 401 Unauthorized" {
        testApp {
            client(audience = "wrong").post("/verify") {
                setBody(baseRequest())
            }.let { response ->
                response.status shouldBe HttpStatusCode.Unauthorized
                response.body<String>() shouldBe ""
            }
        }
    }

    "Payload endpoint without an audience returns 401 Unauthorized" {
        testApp {
            client(audience = null).post("/verify") {
                setBody(baseRequest())
            }.let { response ->
                response.status shouldBe HttpStatusCode.Unauthorized
                response.body<String>() shouldBe ""
            }
        }
    }

    "Payload endpoint with HelseID" {
        testApp {
            val requestBody = baseRequest(bytes = Fixtures.validCopaymentRequestHelseId().bytes!!)

            val response = client(authenticated = true).post("/verify") {
                setBody(requestBody)
            }

            with(response.body<IncomingPayloadResponse>()) {
                response.status shouldBe HttpStatusCode.BadRequest
                processedPayload.shouldBeNull()
                error.shouldNotBeNull {
                    this.code shouldBe ErrorCode.SIGNATURE_VERIFICATION_FAILURE
                    this.description shouldBe "Token does not contain required audience"
                }
            }
        }
    }

    "Payload endpoint with OCSP" {
        testApp {
            val ssn = "01010112345"

            val requestBody = baseRequest()
            val httpResponse = client(authenticated = true).post("/verify") {
                header(
                    "Authorization",
                    "Bearer ${getToken().serialize()}"
                )
                setBody(requestBody)
                contentType(ContentType.Application.Json)
            }
            httpResponse.status shouldBe HttpStatusCode.OK
            httpResponse.body<IncomingPayloadResponse>().error.shouldBeNull()
            httpResponse.body<IncomingPayloadResponse>().processedPayload!!.signedByPid shouldBe ssn
        }
    }

    "Certificate hold should return bad request and proper error message" {
        val crlChecker = mockk<CRLChecker>()
        coEvery { crlChecker.getCRLRevocationInfo(any(), any()) } returns Either.Left(
            VerificationError.Crl("Certificate revoked with reason CERTIFICATE_HOLD")
        )

        testApp(crlChecker = crlChecker) {
            val request = baseRequest()
            val response = client(authenticated = true).post("/verify") {
                setBody(request)
            }

            val body = response.body<IncomingPayloadResponse>()
            response.status shouldBe HttpStatusCode.BadRequest
            body.error.shouldNotBeNull {
                code shouldBe ErrorCode.SIGNATURE_VERIFICATION_FAILURE
                description shouldBe "Certificate revoked with reason CERTIFICATE_HOLD"
            }
            body.processedPayload.shouldBeNull()
        }
    }

    "Payload endpoint with an invalid signature should return bad request with proper error message" {
        val signatureValidator = mockk<SignatureValidator>()
        every { signatureValidator.verifyAndGetCertificate(any()) } returns Either.Left(VerificationError.Signature("Invalid Signature!"))
        val request = baseRequest()

        testApp(signatureValidator) {
            client(authenticated = true).post("/verify") {
                setBody(request)
            }.let { response ->
                val body = response.body<IncomingPayloadResponse>()
                response.status shouldBe HttpStatusCode.BadRequest
                body.error.shouldNotBeNull {
                    this.code shouldBe ErrorCode.SIGNATURE_VERIFICATION_FAILURE
                    this.description shouldBe "Invalid Signature!"
                }
                body.processedPayload.shouldBeNull()
            }
        }
    }
})
