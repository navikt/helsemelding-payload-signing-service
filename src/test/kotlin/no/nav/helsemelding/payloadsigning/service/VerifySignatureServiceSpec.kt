package no.nav.helsemelding.payloadsigning.service

import arrow.core.Either
import arrow.core.right
import com.nimbusds.jwt.SignedJWT
import io.kotest.assertions.arrow.core.shouldBeLeft
import io.kotest.assertions.arrow.core.shouldBeRight
import io.kotest.assertions.withClue
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.coVerifyOrder
import io.mockk.every
import io.mockk.mockk
import no.nav.helsemelding.payloadsigning.verify.crypto.SignatureValidator
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.helseid.NinResolver
import no.nav.helsemelding.payloadsigning.verify.helseid.testutils.HelseIDCreator
import no.nav.helsemelding.payloadsigning.verify.helseid.util.msgHeadNamespaceContext
import no.nav.helsemelding.payloadsigning.verify.model.model.Payload
import no.nav.helsemelding.payloadsigning.verify.ocspstatus.OcspStatusService
import no.nav.helsemelding.payloadsigning.verify.testutils.PayloadTestBase
import no.nav.helsemelding.payloadsigning.verify.testutils.asByteArray
import no.nav.helsemelding.payloadsigning.verify.testutils.testKeystore
import no.nav.helsemelding.payloadsigning.verify.testutils.testMetadataReader
import no.nav.helsemelding.payloadsigning.verify.util.createDocument
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.CRLChecker
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.CertificateValidator
import org.apache.xml.security.utils.Constants
import org.bouncycastle.asn1.x509.Extension
import org.w3c.dom.Document
import org.xml.sax.SAXParseException
import java.security.cert.X509Certificate
import java.util.Base64

class VerifySignatureServiceSpec : PayloadTestBase({
    val metadataReader = testMetadataReader()

    fun buildProcessor(ninResolver: NinResolver): VerifySignatureService {
        val crlChecker = mockk<CRLChecker>()
        coEvery { crlChecker.getCRLRevocationInfo(any(), any()) } returns Either.Right(Unit)
        return VerifySignatureService(
            certificateValidator = CertificateValidator(crlChecker = crlChecker),
            ninResolver = ninResolver,
            metadataReader = metadataReader
        )
    }

    afterSpec { mockOAuth2Server.shutdown() }

    "valid HelseID token supplies the signer PID without looking up OCSP" {
        val pid = "01010000110"
        val creator = HelseIDCreator("helseid/keystore.p12", "PKCS12", "123456789".toCharArray())
        val token = creator.getToken(alias = "docsigner", pid = pid)
        val issueTime = SignedJWT.parse(token).jwtClaimsSet.issueTime.toInstant()
        val attachment = Base64.getEncoder().encodeToString(token.toByteArray())
        val xml = """
            <MsgHead xmlns="${msgHeadNamespaceContext.getNamespaceURI("mh")}" xmlns:bas="${msgHeadNamespaceContext.getNamespaceURI("bas")}">
                <GenDate>$issueTime</GenDate>
                <Document><RefDoc>
                    <MsgType V="A"/>
                    <MimeType>application/jwt</MimeType>
                    <Content><bas:Base64Container>$attachment</bas:Base64Container></Content>
                </RefDoc></Document>
            </MsgHead>
        """.trimIndent()
        val document = createDocument(xml.byteInputStream()).shouldBeRight()
        val signed = SigningService(testKeystore, "samhandler-2024").signXml(document).shouldBeRight()
        val request = baseRequest(signed.asByteArray())
        val ocsp = mockk<OcspStatusService>()
        val resolver = NinResolver(creator.docsignerValidator(), ocsp)

        val result = buildProcessor(resolver).validateReadablePayload(request).shouldBeRight()

        result.signedByPid shouldBe pid
        result.bytes shouldBe request.bytes
        coVerify(exactly = 0) { ocsp.getOCSPStatusFor(any()) }
        coVerify(exactly = 0) { ocsp.getOCSPStatus(any()) }
    }

    "certificate metadata failure after trust validation is returned before resolving identity" {
        val cause = IllegalArgumentException("Unreadable certificate policies")
        val certificate = mockk<X509Certificate> {
            every { getExtensionValue(Extension.certificatePolicies.id) } throws cause
        }
        val signatureValidator = mockk<SignatureValidator> {
            every { verifyAndGetCertificate(any()) } returns certificate.right()
        }
        val certificateValidator = mockk<CertificateValidator> {
            coEvery { validateCertificate(certificate) } returns Unit.right()
        }
        val resolver = mockk<NinResolver>()
        val service = VerifySignatureService(certificateValidator, signatureValidator, resolver, metadataReader)

        service.validateReadablePayload(baseRequest())
            .shouldBeLeft(VerificationError.OcspUnavailable("Unreadable certificate policies", cause))

        coVerifyOrder {
            certificateValidator.validateCertificate(certificate)
            certificate.getExtensionValue(Extension.certificatePolicies.id)
        }
        coVerify(exactly = 0) { resolver.resolveClassified(any(), any()) }
    }

    "validateReadablePayload leaves signedByOrg null when the signing certificate has no org number and leaves signedByPid null" {
        val ninResolver = mockk<NinResolver>()
        coEvery { ninResolver.resolveClassified(any<Document>(), any()) } returns Either.Right(null)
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
        coEvery { ninResolver.resolveClassified(any<Document>(), any()) } returns expectedPid.right()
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
        coEvery { ninResolver.resolveClassified(any<Document>(), any()) } returns null.right()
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
            metadataReader = metadataReader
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
        every { signatureValidator.verifyAndGetCertificate(any()) } returns Either.Left(failure)
        val verifySignatureService = VerifySignatureService(
            certificateValidator = mockk<CertificateValidator>(),
            signatureValidator = signatureValidator,
            ninResolver = mockk(),
            metadataReader = metadataReader
        )
        val payload: Payload = Fixtures.validCopaymentRequest()
        val request = baseRequest(bytes = payload.bytes!!)

        verifySignatureService.validateReadablePayload(request).shouldBeLeft().shouldBeInstanceOf<VerificationError.Signature> {
            it.description shouldBe "Invalid Signature!"
        }
    }

    "validateReadablePayload preserves the XML parser error when the payload is malformed" {
        val verifySignatureService = VerifySignatureService(mockk(), ninResolver = mockk(), metadataReader = metadataReader)
        val request = baseRequest(bytes = "<root>".toByteArray())

        val failure = verifySignatureService.validateReadablePayload(request).shouldBeLeft()
            .shouldBeInstanceOf<VerificationError.Xml>()
        val cause = failure.cause.shouldBeInstanceOf<SAXParseException>()
        failure.description shouldBe cause.message
    }

    "validateReadablePayload registers SIGNATURE_CHECK_FAILED without certificate when the signature element is missing" {
        val verifySignatureService = VerifySignatureService(mockk(), ninResolver = mockk(), metadataReader = metadataReader)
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
        val verifySignatureService = VerifySignatureService(certificateValidator, ninResolver = mockk(), metadataReader = metadataReader)
        val payload: Payload = Fixtures.validCopaymentRequest()
        val request = baseRequest(bytes = payload.bytes!!)
        val certificate = Fixtures.signingCertificate()

        verifySignatureService.validateReadablePayload(request).shouldBeLeft()

        verifySignatureService.validateReadablePayload(request).shouldBeLeft().shouldBeInstanceOf<VerificationError.Certificate> {
            it.description shouldBe "Certificate has expired, serial number: ${certificate.serialNumber.toString(16)}"
        }
    }

    "validateReadablePayload registers SIGNATURE_CHECK_FAILED without certificate when the signature has no readable certificate" {
        val certificateValidator = mockk<CertificateValidator>()
        val ninResolver = mockk<NinResolver>()
        val verifySignatureService = VerifySignatureService(certificateValidator, ninResolver = ninResolver, metadataReader = metadataReader)
        val document = createDocument(Fixtures.validCopaymentRequest().bytes!!.inputStream()).shouldBeRight()
        val keyInfo = document.getElementsByTagNameNS(Constants.SignatureSpecNS, Constants._TAG_KEYINFO).item(0)
        keyInfo.parentNode.removeChild(keyInfo)
        val request = baseRequest(bytes = document.asByteArray())

        verifySignatureService.validateReadablePayload(request).shouldBeLeft().shouldBeInstanceOf<VerificationError.Certificate> {
            it.description shouldBe "Failed to retrieve public X509 certificate from signature element"
        }

        coVerify(exactly = 0) { certificateValidator.validateCertificate(any()) }
        coVerify(exactly = 0) { ninResolver.resolveClassified(any<Document>(), any()) }
    }
})
