package no.nav.helsemelding.payloadsigning.service

import arrow.core.Either
import arrow.core.raise.either
import no.nav.helsemelding.payloadsigning.model.PayloadRequest
import no.nav.helsemelding.payloadsigning.verify.crypto.SignatureValidator
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.helseid.NinResolver
import no.nav.helsemelding.payloadsigning.verify.model.model.Payload
import no.nav.helsemelding.payloadsigning.verify.ocspstatus.BusinessCertificatePolicies
import no.nav.helsemelding.payloadsigning.verify.ocspstatus.getOrganizationNumber
import no.nav.helsemelding.payloadsigning.verify.util.createDocument
import no.nav.helsemelding.payloadsigning.verify.util.retrievePublicX509Certificate
import no.nav.helsemelding.payloadsigning.verify.util.retrieveSignatureElement
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.CertificateValidator

class VerifySignatureService(
    private val certificateValidator: CertificateValidator,
    private val signatureValidator: SignatureValidator = SignatureValidator(),
    private val ninResolver: NinResolver,
    private val businessPolicies: BusinessCertificatePolicies,
    private val organizationNumberDnSearchOrder: List<String>
) {

    suspend fun validateReadablePayload(request: PayloadRequest): Either<VerificationError, Payload> = either {
        val document = Either.catch { createDocument(request.bytes.inputStream()) }
            .mapLeft { VerificationError.Xml(it.message ?: "Invalid XML payload", it) }
            .bind()
        val signature = document.retrieveSignatureElement().bind()
        val certificate = signature.retrievePublicX509Certificate().bind()
        signatureValidator.validate(signature).bind()
        certificateValidator.validateCertificate(certificate)
            .mapLeft {
                if (it is VerificationError.Certificate) {
                    it.copy(description = it.description + ", serial number: ${certificate.serialNumber.toString(16)}")
                } else {
                    it
                }
            }.bind()
        val certificateType = businessPolicies.typeOf(certificate).bind()
        val signedByOrg = certificate.getOrganizationNumber(certificateType, organizationNumberDnSearchOrder).bind()
        val signedByPid = ninResolver.resolve(document, certificate).bind()
        Payload(
            bytes = request.bytes,
            signedByPid = signedByPid,
            signedByOrg = signedByOrg
        )
    }
}
