package no.nav.helsemelding.payloadsigning.service

import arrow.core.Either
import arrow.core.raise.either
import no.nav.helsemelding.payloadsigning.model.PayloadRequest
import no.nav.helsemelding.payloadsigning.verify.crypto.SignatureValidator
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.helseid.NinResolver
import no.nav.helsemelding.payloadsigning.verify.model.model.Payload
import no.nav.helsemelding.payloadsigning.verify.ocspstatus.CertificateMetadataReader
import no.nav.helsemelding.payloadsigning.verify.util.createDocument
import no.nav.helsemelding.payloadsigning.verify.util.retrieveSignatureElement
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.CertificateValidator
import org.w3c.dom.Document
import java.security.cert.X509Certificate

class VerifySignatureService(
    private val certificateValidator: CertificateValidator,
    private val signatureValidator: SignatureValidator = SignatureValidator(),
    private val ninResolver: NinResolver,
    private val metadataReader: CertificateMetadataReader
) {

    suspend fun validateReadablePayload(request: PayloadRequest): Either<VerificationError, Payload> = either {
        val document = parsePayloadDocument(request.bytes).bind()
        val signature = document.retrieveSignatureElement().bind()
        val certificate = signatureValidator.verifyAndGetCertificate(signature).bind()
        validateSigningCertificate(certificate).bind()
        val classified = metadataReader.classify(certificate).bind()
        val signedByOrg = metadataReader.organizationNumber(certificate, classified.type).bind()
        val signedByPid = ninResolver.resolveClassified(document, classified).bind()
        Payload(
            bytes = request.bytes,
            signedByPid = signedByPid,
            signedByOrg = signedByOrg
        )
    }

    private fun parsePayloadDocument(bytes: ByteArray): Either<VerificationError.Xml, Document> =
        Either.catch { createDocument(bytes.inputStream()) }
            .mapLeft { VerificationError.Xml(it.message ?: "Invalid XML payload", it) }

    private suspend fun validateSigningCertificate(certificate: X509Certificate): Either<VerificationError, Unit> =
        certificateValidator.validateCertificate(certificate)
            .mapLeft { it.withCertificateSerialNumber(certificate) }

    private fun VerificationError.withCertificateSerialNumber(certificate: X509Certificate): VerificationError =
        if (this is VerificationError.Certificate) {
            copy(description = "$description, serial number: ${certificate.serialNumber.toString(16)}")
        } else {
            this
        }
}
