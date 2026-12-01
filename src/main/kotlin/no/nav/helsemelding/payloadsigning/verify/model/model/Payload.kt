package no.nav.helsemelding.payloadsigning.verify.model.model

import kotlinx.serialization.Serializable

@Serializable
data class IncomingPayloadResponse(
    val processedPayload: Payload? = null,
    val error: PayloadError? = null
)

@Serializable
data class Payload(
    val bytes: ByteArray? = null,
    val signedByPid: String? = null,
    val signedByOrg: String? = null
)

@Serializable
data class PayloadError(
    val code: ErrorCode,
    val description: String
)

enum class ErrorCode {
    SIGNATURE_VERIFICATION_FAILURE,
    UNKNOWN
}
