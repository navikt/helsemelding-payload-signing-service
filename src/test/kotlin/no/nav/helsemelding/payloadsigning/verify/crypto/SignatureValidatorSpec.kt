package no.nav.helsemelding.payloadsigning.verify.crypto

import io.kotest.assertions.arrow.core.shouldBeLeft
import io.kotest.assertions.arrow.core.shouldBeRight
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.mockk.every
import io.mockk.mockk
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.util.createDocument
import no.nav.helsemelding.payloadsigning.verify.util.retrievePublicX509Certificate
import no.nav.helsemelding.payloadsigning.verify.util.retrieveSignatureElement
import org.apache.xml.security.signature.MissingResourceFailureException
import org.apache.xml.security.signature.XMLSignature
import java.security.cert.X509Certificate

class SignatureValidatorSpec : StringSpec({

    "Payload signature is valid" {
        val document = SignatureValidatorSpec::class.java.classLoader
            .getResourceAsStream("payload.xml")!!.use { createDocument(it).shouldBeRight() }
        val signature = document.retrieveSignatureElement().shouldBeRight()
        val validator = SignatureValidator()
        validator.validate(signature).shouldBeRight(Unit)
        validator.verifyAndGetCertificate(signature).shouldBeRight(signature.retrievePublicX509Certificate().shouldBeRight())
    }

    "A false signature check is a typed signature rejection" {
        val signature = mockk<XMLSignature>()
        every { signature.keyInfo.x509Certificate } returns mockk<X509Certificate>()
        every { signature.checkSignatureValue(any<X509Certificate>()) } returns false

        SignatureValidator().validate(signature).shouldBeLeft(VerificationError.Signature("Invalid Signature!"))
    }

    "A missing reference is an invalid signature rather than an XML failure" {
        val signature = mockk<XMLSignature>()
        every { signature.keyInfo.x509Certificate } returns mockk<X509Certificate>()
        val cause = mockk<MissingResourceFailureException>()
        every { signature.checkSignatureValue(any<X509Certificate>()) } throws cause

        SignatureValidator().validate(signature).shouldBeLeft(VerificationError.Signature("Invalid Signature!", cause))
    }

    "Other signature library failures retain their description and UNKNOWN classification" {
        val signature = mockk<XMLSignature>()
        every { signature.keyInfo.x509Certificate } returns mockk<X509Certificate>()
        every { signature.checkSignatureValue(any<X509Certificate>()) } throws IllegalStateException("Unsupported signature operation")

        val failure = SignatureValidator().validate(signature).shouldBeLeft()
        failure.shouldBeInstanceOf<VerificationError.Xml>().description shouldBe "Unsupported signature operation"
    }
})
