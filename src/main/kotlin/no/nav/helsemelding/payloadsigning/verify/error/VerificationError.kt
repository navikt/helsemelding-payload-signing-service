package no.nav.helsemelding.payloadsigning.verify.error

import no.nav.helsemelding.payloadsigning.verify.error.VerificationError.Certificate
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError.Crl
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError.HelseId
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError.OcspUnavailable
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError.OcspValidation
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError.Signature
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError.Unexpected
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError.Xml
import no.nav.helsemelding.payloadsigning.verify.model.model.ErrorCode
import no.nav.helsemelding.payloadsigning.verify.model.model.PayloadError

sealed interface VerificationError {
    val description: String
    val cause: Throwable?

    data class Xml(override val description: String, override val cause: Throwable? = null) : VerificationError
    data class Unexpected(override val description: String, override val cause: Throwable? = null) : VerificationError
    data class Signature(override val description: String, override val cause: Throwable? = null) : VerificationError
    data class Certificate(override val description: String, override val cause: Throwable? = null) : VerificationError
    data class Crl(override val description: String, override val cause: Throwable? = null) : VerificationError
    data class HelseId(override val description: String, override val cause: Throwable? = null) : VerificationError
    data class OcspValidation(override val description: String, override val cause: Throwable? = null) : VerificationError
    data class OcspUnavailable(override val description: String, override val cause: Throwable? = null) : VerificationError
}

fun VerificationError.toPayloadError(): PayloadError = PayloadError(
    code = when (this) {
        is Signature,
        is Certificate,
        is Crl,
        is OcspValidation,
        is HelseId,
        is OcspUnavailable,
        is Xml -> ErrorCode.SIGNATURE_VERIFICATION_FAILURE

        is Unexpected -> ErrorCode.UNKNOWN
    },
    description = description
)
