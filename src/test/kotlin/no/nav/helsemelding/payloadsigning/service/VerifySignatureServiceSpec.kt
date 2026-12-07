package no.nav.helsemelding.payloadsigning.service

import arrow.core.Either
import arrow.core.right
import io.kotest.assertions.arrow.core.shouldBeLeft
import io.kotest.assertions.arrow.core.shouldBeRight
import io.kotest.assertions.withClue
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import no.nav.helsemelding.payloadsigning.config
import no.nav.helsemelding.payloadsigning.verify.crypto.SignatureValidator
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.helseid.NinResolver
import no.nav.helsemelding.payloadsigning.verify.model.model.Payload
import no.nav.helsemelding.payloadsigning.verify.testutils.PayloadTestBase
import no.nav.helsemelding.payloadsigning.verify.testutils.asByteArray
import no.nav.helsemelding.payloadsigning.verify.testutils.testBusinessPolicies
import no.nav.helsemelding.payloadsigning.verify.util.createDocument
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.CRLChecker
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.CertificateValidator
import org.apache.xml.security.utils.Constants
import org.w3c.dom.Document

class VerifySignatureServiceSpec : PayloadTestBase({
    val dnSearchOrder = config().organizationNumberDnSearchOrder

    fun buildProcessor(ninResolver: NinResolver): VerifySignatureService {
        val crlChecker = mockk<CRLChecker>()
        coEvery { crlChecker.getCRLRevocationInfo(any(), any()) } returns Either.Right(Unit)
        return VerifySignatureService(
            certificateValidator = CertificateValidator(crlChecker = crlChecker),
            ninResolver = ninResolver,
            businessPolicies = testBusinessPolicies,
            organizationNumberDnSearchOrder = dnSearchOrder
        )
    }

    afterSpec { mockOAuth2Server.shutdown() }

    "validateReadablePayload leaves signedByOrg null when the signing certificate has no org number and leaves signedByPid null" {
        val ninResolver = mockk<NinResolver>()
        coEvery { ninResolver.resolve(any<Document>(), any()) } returns Either.Right(null)
        val payload: Payload = Fixtures.validCopaymentRequest()
        val request = baseRequest(bytes = payload.bytes!!)

        val result = buildProcessor(ninResolver).validateReadablePayload(request)
            .shouldBeInstanceOf<Either.Right<Payload>>().value

        result.bytes shouldBe request.bytes
        result.signedByPid.shouldBeNull()
        withClue("signedByOrg must be null when no org number can be extracted from the signing certificate") {
            result.signedByOrg.shouldBeNull()
        }
    }

    "validateReadablePayload populates signedByPid via ninResolver when the OCSP check is enabled and leaves signedByOrg null" {
        val expectedPid = "01010112345"
        val ninResolver = mockk<NinResolver>()
        coEvery { ninResolver.resolve(any<Document>(), any()) } returns expectedPid.right()
        val payload: Payload = Fixtures.validCopaymentRequest()
        val request = baseRequest(bytes = payload.bytes!!)

        val result = buildProcessor(ninResolver).validateReadablePayload(request)
            .shouldBeInstanceOf<Either.Right<Payload>>().value

        withClue("signedByOrg must stay null when signing is disabled") {
            result.signedByOrg.shouldBeNull()
        }
        withClue("signedByPid must be populated from the ninResolver when the OCSP check is enabled") {
            result.signedByPid shouldBe expectedPid
        }
    }

    "validateReadablePayload leaves both signedByPid and signedByOrg null when null nin is resolved" {
        val ninResolver = mockk<NinResolver>()
        coEvery { ninResolver.resolve(any<Document>(), any()) } returns null.right()
        val processor = buildProcessor(ninResolver)
        val payload: Payload = Fixtures.validCopaymentRequest()
        val request = baseRequest(bytes = payload.bytes!!)

        val result = processor.validateReadablePayload(request).shouldBeRight()
        result.signedByPid.shouldBeNull()
        result.signedByOrg.shouldBeNull()
    }

    "validateReadablePayload propagates technical CRL fetch failures instead of converting them into a PayloadException" {
        val crlChecker = mockk<CRLChecker>()
        val failure = VerificationError.Crl("CRL endpoint unreachable")
        coEvery { crlChecker.getCRLRevocationInfo(any(), any()) } returns Either.Left(failure)
        val verifySignatureService = VerifySignatureService(
            CertificateValidator(crlChecker = crlChecker),
            ninResolver = mockk(),
            businessPolicies = testBusinessPolicies,
            organizationNumberDnSearchOrder = dnSearchOrder
        )
        val payload: Payload = Fixtures.validCopaymentRequest()
        val request = baseRequest(bytes = payload.bytes!!)

        verifySignatureService.validateReadablePayload(request).shouldBeLeft().shouldBeInstanceOf<VerificationError.Crl> {
            it.description shouldBe "CRL endpoint unreachable"
        }
    }

    "validateReadablePayload registers SIGNATURE_CHECK_FAILED with certificate when the XML signature is invalid" {
        val signatureValidator = mockk<SignatureValidator>()
        val failure = VerificationError.Signature("Invalid Signature!")
        every { signatureValidator.validate(any()) } returns Either.Left(failure)
        val verifySignatureService = VerifySignatureService(
            certificateValidator = mockk<CertificateValidator>(),
            signatureValidator = signatureValidator,
            ninResolver = mockk(),
            businessPolicies = testBusinessPolicies,
            organizationNumberDnSearchOrder = dnSearchOrder
        )
        val payload: Payload = Fixtures.validCopaymentRequest()
        val request = baseRequest(bytes = payload.bytes!!)

        verifySignatureService.validateReadablePayload(request).shouldBeLeft().shouldBeInstanceOf<VerificationError.Signature> {
            it.description shouldBe "Invalid Signature!"
        }
    }

    "validateReadablePayload registers SIGNATURE_CHECK_FAILED without certificate when the signature element is missing" {
        val verifySignatureService = VerifySignatureService(
            mockk<CertificateValidator>(), ninResolver = mockk(), businessPolicies = testBusinessPolicies, organizationNumberDnSearchOrder = dnSearchOrder
        )
        val payload: Payload = Fixtures.validCopaymentRequest().copy(bytes = "<unsigned/>".toByteArray())
        val request = baseRequest(bytes = payload.bytes!!)

        verifySignatureService.validateReadablePayload(request).shouldBeLeft().shouldBeInstanceOf<VerificationError.Signature> {
            it.description shouldBe "No signature element found in payload"
        }
    }

    "validateReadablePayload registers SIGNATURE_CHECK_FAILED and Certificate error with serial number when certificate validation fails" {
        val certificateValidator = mockk<CertificateValidator>()
        coEvery { certificateValidator.validateCertificate(any()) } returns Either.Left(
            VerificationError.Certificate("Certificate has expired")
        )
        val verifySignatureService = VerifySignatureService(
            certificateValidator, ninResolver = mockk(), businessPolicies = testBusinessPolicies, organizationNumberDnSearchOrder = dnSearchOrder
        )
        val payload: Payload = Fixtures.validCopaymentRequest()
        val request = baseRequest(bytes = payload.bytes!!)
        val certificate = Fixtures.signingCertificate()

        verifySignatureService.validateReadablePayload(request).shouldBeLeft()

        verifySignatureService.validateReadablePayload(request).shouldBeLeft().shouldBeInstanceOf<VerificationError.Certificate> {
            it.description shouldBe "Certificate has expired, serial number: ${certificate.serialNumber.toString(16)}"
        }
    }

    "validateReadablePayload registers SIGNATURE_CHECK_FAILED without certificate when the signature has no readable certificate" {
        val signatureValidator = mockk<SignatureValidator>()
        val certificateValidator = mockk<CertificateValidator>()
        val verifySignatureService =
            VerifySignatureService(certificateValidator, signatureValidator, mockk(), testBusinessPolicies, dnSearchOrder)
        val document = createDocument(Fixtures.validCopaymentRequest().bytes!!.inputStream())
        val keyInfo = document.getElementsByTagNameNS(Constants.SignatureSpecNS, Constants._TAG_KEYINFO).item(0)
        keyInfo.parentNode.removeChild(keyInfo)
        val request = baseRequest(bytes = document.asByteArray())

        verifySignatureService.validateReadablePayload(request).shouldBeLeft().shouldBeInstanceOf<VerificationError.Certificate> {
            it.description shouldBe "Failed to retrieve public X509 certificate from signature element"
        }

        verify(exactly = 0) { signatureValidator.validate(any()) }
        coVerify(exactly = 0) { certificateValidator.validateCertificate(any()) }
    }
})
