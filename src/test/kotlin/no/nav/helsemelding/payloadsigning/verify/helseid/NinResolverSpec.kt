package no.nav.helsemelding.payloadsigning.verify.helseid

import arrow.core.Either
import arrow.core.right
import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import io.kotest.assertions.arrow.core.shouldBeLeft
import io.kotest.assertions.arrow.core.shouldBeRight
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.helseid.testutils.HelseIDCreator
import no.nav.helsemelding.payloadsigning.verify.helseid.testutils.ResourceUtil
import no.nav.helsemelding.payloadsigning.verify.helseid.testutils.XMLUtil
import no.nav.helsemelding.payloadsigning.verify.helseid.util.msgHeadNamespaceContext
import no.nav.helsemelding.payloadsigning.verify.ocspstatus.CertificateInfo
import no.nav.helsemelding.payloadsigning.verify.ocspstatus.OcspStatusService
import java.security.cert.X509Certificate
import java.time.Instant
import java.time.LocalDateTime
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.DateTimeParseException
import java.util.Base64
import java.util.TimeZone
import java.util.concurrent.CancellationException

class NinResolverSpec : StringSpec({
    val validAudience = "nav:sign-message"
    val validScope = "nav:sign-message/msghead"
    val helseIDCreator = HelseIDCreator("helseid/keystore.p12", "PKCS12", "123456789".toCharArray())
    val validator = helseIDCreator.docsignerValidator()

    fun buildToken(pid: String, audiences: List<String>, scopes: List<String>) = helseIDCreator.getToken(
        alias = "docsigner",
        pid = pid,
        scopes = scopes,
        audiences = audiences,
        algorithm = JWSAlgorithm.RS256,
        type = JOSEObjectType.JWT
    )

    fun document(date: String? = null) = XMLUtil.createDocument(
        """<MsgHead xmlns="${msgHeadNamespaceContext.getNamespaceURI("mh")}">${date?.let { "<GenDate>$it</GenDate>" } ?: ""}</MsgHead>"""
    )

    "validate with OK helseID token" {
        val myId = "01010000110"
        val validToken = buildToken(myId, listOf(validAudience), listOf(validScope))
        val resolver = NinResolver(validator, mockk())

        resolver.resolve(Base64.getEncoder().encodeToString(validToken.toByteArray()), Instant.now()) shouldBe Either.Right(myId)
    }

    "validate with failing helseID token" {
        val token = buildToken("whateverId", listOf("whatever_audience"), listOf(validScope))
        val resolver = NinResolver(validator, mockk())

        resolver.resolve(Base64.getEncoder().encodeToString(token.toByteArray()), Instant.now())
            .shouldBeLeft(VerificationError.HelseId("Token does not contain required audience"))
    }

    "the first matching descendant GenDate is interpreted in Oslo when it has no zone" {
        val defaultTimeZone = TimeZone.getDefault()
        val zonelessDate = "2024-06-15T10:00:00"
        val expectedInstant = LocalDateTime.parse(zonelessDate).atZone(ZoneId.of("Europe/Oslo")).toInstant()

        try {
            TimeZone.setDefault(TimeZone.getTimeZone("America/New_York"))
            val tokens = mockk<HelseIdTokenValidator>()
            every { tokens.getHelseIdTokenFromDocument(any()) } returns Either.Right("token")
            every { tokens.getValidatedNin("token", expectedInstant) } returns Either.Right("pid")
            val ns = msgHeadNamespaceContext.getNamespaceURI("mh")
            val doc = XMLUtil.createDocument(
                """<MsgHead xmlns="$ns"><Nested><GenDate>$zonelessDate</GenDate></Nested><GenDate>wrong</GenDate></MsgHead>"""
            )

            NinResolver(tokens, mockk()).resolve(doc, mockk()).shouldBeRight("pid")
        } finally {
            TimeZone.setDefault(defaultTimeZone)
        }
    }

    "zoned GenDate retains its offset" {
        val date = "2024-06-15T10:00:00Z"
        val tokens = mockk<HelseIdTokenValidator>()
        val ocsp = mockk<OcspStatusService>()
        val certificate = mockk<X509Certificate>()
        every { tokens.getHelseIdTokenFromDocument(any()) } returns Either.Right("token")
        every { tokens.getValidatedNin("token", Instant.parse(date)) } returns Either.Right("pid")

        NinResolver(tokens, ocsp).resolve(document(date), certificate) shouldBe Either.Right("pid")

        coVerify(exactly = 0) { ocsp.getOCSPStatus(any()) }
    }

    "validate with document missing helseID" {
        val doc = XMLUtil.createDocument(
            Base64.getDecoder().decode(ResourceUtil.getStringClasspathResource("helseid/testdata/m1.with.attachment.not.helseid.b64"))
        )
        val mockCertificate = mockk<X509Certificate>()
        val mockInfo = mockk<CertificateInfo>()
        val mockOcspStatusService = mockk<OcspStatusService>()
        coEvery {
            mockInfo.nin
        }.returns("theNin")
        coEvery {
            mockOcspStatusService.getOCSPStatus(mockCertificate)
        }.returns(mockInfo.right())

        val resolver = NinResolver(tokenValidator = validator, ocspStatusService = mockOcspStatusService)
        resolver.resolve(doc, mockCertificate) shouldBeRight "theNin"
    }

    "token extraction failure stops before token validation and OCSP" {
        val tokens = mockk<HelseIdTokenValidator>()
        val ocsp = mockk<OcspStatusService>()
        val failure = VerificationError.HelseId("multiple tokens")
        every { tokens.getHelseIdTokenFromDocument(any()) } returns Either.Left(failure)

        NinResolver(tokens, ocsp).resolve(document(), mockk()).shouldBeLeft(failure)

        verify(exactly = 0) { tokens.getValidatedNin(any(), any()) }
        coVerify(exactly = 0) { ocsp.getOCSPStatus(any()) }
    }

    "invalid token does not select OCSP" {
        val token = buildToken("pid", listOf("wrong audience"), listOf(validScope))
        val tokens = io.mockk.spyk(validator)
        val ocsp = mockk<OcspStatusService>()
        every { tokens.getHelseIdTokenFromDocument(any()) } returns Either.Right(token)

        NinResolver(tokens, ocsp).resolve(document(Instant.now().toString()), mockk())
            .shouldBeLeft(VerificationError.HelseId("Token does not contain required audience"))

        coVerify(exactly = 0) { ocsp.getOCSPStatus(any()) }
    }

    "missing GenDate with a token stops before validation and OCSP" {
        val tokens = mockk<HelseIdTokenValidator>()
        val ocsp = mockk<OcspStatusService>()
        every { tokens.getHelseIdTokenFromDocument(any()) } returns Either.Right("token")

        NinResolver(tokens, ocsp).resolve(document(), mockk())
            .shouldBeLeft(VerificationError.HelseId("GenDate element missing or empty in document"))

        verify(exactly = 0) { tokens.getValidatedNin(any(), any()) }
        coVerify(exactly = 0) { ocsp.getOCSPStatus(any()) }
    }

    listOf("", "not-a-date", "2024-06-15T10:00:00+99:00").forEach { date ->
        "invalid GenDate '$date' returns the local parse failure without OCSP fallback" {
            val tokens = mockk<HelseIdTokenValidator>()
            val ocsp = mockk<OcspStatusService>()
            every { tokens.getHelseIdTokenFromDocument(any()) } returns Either.Right("token")
            val expected = shouldThrow<DateTimeParseException> {
                LocalDateTime.parse(date, DateTimeFormatter.ISO_LOCAL_DATE_TIME)
            }

            val failure = NinResolver(tokens, ocsp).resolve(document(date), mockk()).shouldBeLeft()
                .shouldBeInstanceOf<VerificationError.HelseId>()

            failure.description shouldBe expected.message
            failure.cause.shouldBeInstanceOf<DateTimeParseException>()
            verify(exactly = 0) { tokens.getValidatedNin(any(), any()) }
            coVerify(exactly = 0) { ocsp.getOCSPStatus(any()) }
        }
    }

    "permitted absent identity selects OCSP" {
        val tokens = mockk<HelseIdTokenValidator>()
        val ocsp = mockk<OcspStatusService>()
        val info = mockk<CertificateInfo>()
        every { tokens.getHelseIdTokenFromDocument(any()) } returns Either.Right("token")
        every { tokens.getValidatedNin(any(), any()) } returns Either.Right(null)
        every { info.nin } returns null
        coEvery { ocsp.getOCSPStatus(any()) } returns Either.Right(info)

        NinResolver(tokens, ocsp).resolve(document(Instant.now().toString()), mockk()) shouldBe Either.Right(null)
    }

    "OCSP failure propagates when there is no token" {
        val tokens = mockk<HelseIdTokenValidator>()
        val ocsp = mockk<OcspStatusService>()
        val failure = VerificationError.OcspUnavailable("OCSP unavailable")
        every { tokens.getHelseIdTokenFromDocument(any()) } returns Either.Right(null)
        coEvery { ocsp.getOCSPStatus(any()) } returns Either.Left(failure)

        NinResolver(tokens, ocsp).resolve(document(), mockk()).shouldBeLeft(failure)
    }

    "OCSP cancellation propagates when there is no token" {
        val tokens = mockk<HelseIdTokenValidator>()
        val ocsp = mockk<OcspStatusService>()
        val cancellation = CancellationException("cancelled")
        every { tokens.getHelseIdTokenFromDocument(any()) } returns Either.Right(null)
        coEvery { ocsp.getOCSPStatus(any()) } throws cancellation

        shouldThrow<CancellationException> {
            NinResolver(tokens, ocsp).resolve(document(), mockk())
        } shouldBe cancellation
    }
})
