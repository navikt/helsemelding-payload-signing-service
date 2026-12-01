package no.nav.helsemelding.payloadsigning.verify.crypto

import arrow.core.Either
import arrow.core.raise.either
import arrow.core.raise.ensure
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.util.retrievePublicX509Certificate
import org.apache.xml.security.Init
import org.apache.xml.security.signature.MissingResourceFailureException
import org.apache.xml.security.signature.XMLSignature

class SignatureValidator {
    init {
        System.setProperty("org.apache.xml.security.ignoreLineBreaks", "true")
        Init.init()
    }

    fun validate(xmlSignature: XMLSignature): Either<VerificationError, Unit> = either {
        val certificate = xmlSignature.retrievePublicX509Certificate().bind()
        val valid = Either.catch { xmlSignature.checkSignatureValue(certificate) }
            .mapLeft {
                when (it) {
                    is MissingResourceFailureException -> VerificationError.Signature("Invalid Signature!", it)
                    else -> VerificationError.Xml(it.message ?: "Failed to validate XML signature", it)
                }
            }.bind()
        ensure(valid) { VerificationError.Signature("Invalid Signature!") }
    }
}
