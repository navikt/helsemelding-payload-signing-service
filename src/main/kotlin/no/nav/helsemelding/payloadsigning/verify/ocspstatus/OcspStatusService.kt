package no.nav.helsemelding.payloadsigning.verify.ocspstatus

import arrow.core.Either
import arrow.core.raise.either
import arrow.core.raise.ensure
import arrow.core.raise.ensureNotNull
import io.github.oshai.kotlinlogging.KotlinLogging
import io.ktor.client.HttpClient
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.readRawBytes
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import no.nav.helsemelding.payloadsigning.config
import no.nav.helsemelding.payloadsigning.keystore.KeyStoreManager
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.ocspstatus.CertificateMetadataReader.ClassifiedCertificate
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.CertificateAuthority
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers
import org.bouncycastle.asn1.ocsp.OCSPResponseStatus
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.RFC4519Style
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.ExtensionsGenerator
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.ocsp.BasicOCSPResp
import org.bouncycastle.cert.ocsp.CertificateID
import org.bouncycastle.cert.ocsp.OCSPException
import org.bouncycastle.cert.ocsp.OCSPReq
import org.bouncycastle.cert.ocsp.OCSPReqBuilder
import org.bouncycastle.cert.ocsp.OCSPResp
import org.bouncycastle.cert.ocsp.SingleResp
import org.bouncycastle.cert.ocsp.jcajce.JcaCertificateID
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.ContentVerifierProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder
import java.io.IOException
import java.security.cert.X509Certificate

private val log = KotlinLogging.logger {}

internal data class ValidatedOcspResponse(val basic: BasicOCSPResp, val single: SingleResp)

private const val OCSP_REQUEST_SIGNING_ALGORITHM = "SHA256WITHRSAENCRYPTION"

class OcspStatusService(
    val httpClient: HttpClient,
    val signingKeyStoreManager: KeyStoreManager,
    private val certificateAuthorities: List<CertificateAuthority>,
    private val metadataReader: CertificateMetadataReader,
    private val trustStore: KeyStoreManager = KeyStoreManager(config().trustStore)
) {
    private val bcProvider = BouncyCastleProvider()

    private fun requestExtensions(
        subjectCertificate: X509Certificate,
        issuerCertificate: X509Certificate,
        certificateType: CertificateType
    ): Either<VerificationError, ExtensionsGenerator> = either {
        val issuerAlias = Either.catch { subjectCertificate.issuerX500Principal.name }.mapLeft(::requestFailure).bind()
        val issuerChain = signingKeyStoreManager.getCertificateChain(issuerAlias).mapLeft(::requestFailure).bind()
        val issuerName = Either.catch { X500Name(issuerCertificate.subjectX500Principal.name) }.mapLeft(::requestFailure).bind()
        val extensions = ExtensionsGenerator()
        extensions.addServiceLocator(subjectCertificate, issuerName, issuerChain).mapLeft { requestFailure(it.cause) }.bind()
        if (certificateType == CertificateType.PERSONAL) extensions.addSsnExtension().mapLeft(::requestFailure).bind()
        extensions.addNonceExtension().mapLeft(::requestFailure).bind()
        extensions
    }

    private fun buildSignedRequest(
        subjectCertificate: X509Certificate,
        issuerCertificate: X509Certificate,
        certificateType: CertificateType
    ): Either<VerificationError, OCSPReq> = either {
        val extensions = requestExtensions(subjectCertificate, issuerCertificate, certificateType).bind()
        Either.catch {
            val (requestSigningKey, requestSigningCertificate) = signingKeyStoreManager.getKeyForIssuer(issuerCertificate.issuerX500Principal)
            val builder = OCSPReqBuilder()
            builder.setRequestExtensions(extensions.generate())
            builder.setRequestorName(GeneralName(GeneralName.directoryName, requestSigningCertificate.subjectX500Principal.name))
            val digests = JcaDigestCalculatorProviderBuilder().setProvider(bcProvider).build()
            builder.addRequest(JcaCertificateID(digests.get(CertificateID.HASH_SHA1), issuerCertificate, subjectCertificate.serialNumber))
            val signer = JcaContentSignerBuilder(OCSP_REQUEST_SIGNING_ALGORITHM).setProvider(bcProvider).build(requestSigningKey)
            val signingAlias = signingKeyStoreManager.getCertificateAlias(requestSigningCertificate)
            val signingChain = signingKeyStoreManager.getCertificateChain(signingAlias).mapLeft(::requestFailure).bind()
            builder.build(signer, signingChain).also { log.debug { "OCSP Request created" } }
        }.mapLeft(::requestFailure).bind()
    }

    private fun requestFailure(cause: Throwable?): VerificationError =
        VerificationError.OcspValidation("Failed to create OCSP request", cause)

    private fun findIssuerCertificate(certificateIssuer: String): Either<VerificationError, X509Certificate> = either {
        val certificate = certificateMetadata {
            trustStore.aliasSequence().map { trustStore.getCertificate(it) }
                .firstOrNull { it.subjectX500Principal.name == certificateIssuer }
        }.bind()
        ensureNotNull(certificate) {
            log.warn { "Could not find issuer certificate for '$certificateIssuer'; cannot send OCSP requests to this CA" }
            VerificationError.OcspValidation("Could not find issuer certificate for '$certificateIssuer'")
        }
    }

    suspend fun postOCSPRequest(url: String, encoded: ByteArray): Either<VerificationError, OCSPResp> {
        log.debug { "OCSP URL: $url" }
        return Either.catch {
            withContext(Dispatchers.IO) {
                val response = httpClient.post(url) { setBody(encoded) }
                OCSPResp(response.readRawBytes())
            }
        }.mapLeft(::toOcspUnavailableError)
    }

    private fun toOcspUnavailableError(cause: Throwable): VerificationError.OcspUnavailable =
        VerificationError.OcspUnavailable(
            if (cause is IOException) {
                "Failed to create OCSP response"
            } else {
                "Unknown error during OCSP request. The OCSP endpoint may be down"
            },
            cause
        )

    suspend fun getOCSPStatus(certificate: X509Certificate): Either<VerificationError, CertificateInfo> =
        getOCSPStatus(certificate) { metadataReader.typeOf(certificate) }

    internal suspend fun getOCSPStatusFor(classified: ClassifiedCertificate): Either<VerificationError, CertificateInfo> =
        getOCSPStatus(classified.certificate) { classified.typeFor(metadataReader) }

    private suspend fun getOCSPStatus(
        certificate: X509Certificate,
        readType: () -> Either<VerificationError, CertificateType>
    ): Either<VerificationError, CertificateInfo> = either {
        val certificateIssuer = certificateMetadata { certificate.issuerX500Principal.name }.bind()
        val issuerCertificate = findIssuerCertificate(certificateIssuer).bind()
        val certificateType = readType().mapLeft { requestFailure(it.cause) }.bind()
        val request = buildSignedRequest(certificate, issuerCertificate, certificateType).bind()
        val validatedResponse = fetchValidatedResponse(request, issuerCertificate).bind()
        val ssn = getSSN(validatedResponse).bind()
        if (certificateType == CertificateType.PERSONAL) validateNin(ssn).bind()
        createCertificateInfoFromOCSPResponse(certificate, validatedResponse.single, ssn, certificateType, metadataReader).bind()
    }

    private suspend fun fetchValidatedResponse(
        request: OCSPReq,
        issuerCertificate: X509Certificate
    ): Either<VerificationError, ValidatedOcspResponse> = either {
        val ocspUrl = endpointFor(issuerCertificate).bind()
        val encoded = certificateMetadata { request.encoded }.bind()
        val response = postOCSPRequest(ocspUrl, encoded).bind()
        val requestNonce = certificateMetadata { request.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce) }.bind()
        validateOcspResponse(response, requestNonce, issuerCertificate).bind()
    }

    private fun endpointFor(issuerCertificate: X509Certificate): Either<VerificationError, String> = either {
        val issuerName = certificateMetadata { issuerCertificate.subjectX500Principal.name }.bind()
        log.debug { "Checking certificateAuthorities for: $issuerName" }
        val ocspUrl = certificateMetadata {
            certificateAuthorities.firstOrNull {
                log.debug { "Checking: ${it.dn}" }
                X500Name(it.dn) == X500Name(issuerName)
            }?.ocspUrl
        }.bind()
        ensureNotNull(ocspUrl) { VerificationError.OcspValidation("$issuerName not found in CA-list config.") }
    }

    internal fun validateNin(nin: String): Either<VerificationError, Unit> = either {
        ensure(nin.isNotBlank()) { VerificationError.OcspValidation("OCSP national identity number is blank") }
    }

    internal fun validateOcspResponse(
        response: OCSPResp,
        requestNonce: Extension?,
        issuerCertificate: X509Certificate
    ): Either<VerificationError, ValidatedOcspResponse> = either {
        validateResponseStatus(response).bind()
        val basicResponse = getBasicOCSPResp(response).bind()
        validateResponseNonce(basicResponse, requestNonce).bind()
        val certificates = certificateMetadata { basicResponse.certs }.bind()
        verifyOCSPCerts(basicResponse, certificates, issuerCertificate).bind()
        ValidatedOcspResponse(basicResponse, singleResponse(basicResponse).bind())
    }

    private fun validateResponseStatus(response: OCSPResp): Either<VerificationError, Unit> = either {
        val status = certificateMetadata { response.status }.bind()
        ensure(status == OCSPResponseStatus.SUCCESSFUL) {
            VerificationError.OcspValidation("OCSP request failed with status ${OCSPResponseStatus.getInstance(status)}")
        }
        log.info { "OCSP Request successful" }
    }

    private fun validateResponseNonce(response: BasicOCSPResp, requestNonce: Extension?): Either<VerificationError, Unit> = either {
        val responseNonce = certificateMetadata { response.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce) }.bind()
        ensure(requestNonce != null && requestNonce == responseNonce) {
            VerificationError.OcspValidation("OCSP response nonce failed to validate")
        }
    }

    private fun singleResponse(response: BasicOCSPResp): Either<VerificationError, SingleResp> = either {
        val responses = certificateMetadata { response.responses }.bind()
        ensure(responses.size == 1) {
            VerificationError.OcspValidation("OCSP response included wrong number of status, expected one")
        }
        responses.single()
    }

    private fun verifyOCSPCerts(
        basicOCSPResponse: BasicOCSPResp,
        certificates: Array<X509CertificateHolder>,
        issuerCertificate: X509Certificate
    ): Either<VerificationError, Unit> = either {
        val verifier = verifierForResponse(certificates, issuerCertificate).bind()
        val valid = certificateMetadata { basicOCSPResponse.isSignatureValid(verifier) }.bind()
        ensure(valid) { VerificationError.OcspValidation("OCSP response failed to verify") }
    }.mapLeft {
        VerificationError.OcspValidation(
            "OCSP response validation failed",
            it.cause ?: IllegalStateException(it.description)
        )
    }

    private fun verifierForResponse(
        certificates: Array<X509CertificateHolder>,
        issuerCertificate: X509Certificate
    ): Either<VerificationError, ContentVerifierProvider> = either {
        val builder = JcaContentVerifierProviderBuilder()
        if (certificates.isEmpty()) {
            certificateMetadata { builder.build(issuerCertificate) }.bind()
        } else {
            val responderCertificate = certificates[0]
            val issuerName = certificateMetadata { X500Name(issuerCertificate.subjectX500Principal.name) }.bind()
            verifyProvider(responderCertificate, issuerName).bind()
            certificateMetadata { builder.build(responderCertificate) }.bind()
        }
    }

    private fun verifyProvider(cert: X509CertificateHolder, provider: X500Name): Either<VerificationError, Unit> = either {
        val issuer = certificateMetadata { cert.issuer }.bind()
        val matches = certificateMetadata { RFC4519Style.INSTANCE.areEqual(provider, issuer) }.bind()
        ensure(matches) { VerificationError.OcspValidation("OCSP response received from unexpected provider: $issuer") }
    }

    private fun getBasicOCSPResp(response: OCSPResp): Either<VerificationError, BasicOCSPResp> =
        Either.catch { response.responseObject as BasicOCSPResp }.mapLeft {
            if (it is OCSPException) {
                VerificationError.OcspValidation("Failed to create OCSP response", it)
            } else {
                VerificationError.OcspUnavailable(it.message ?: "Unknown error during OCSP request", it)
            }
        }
}
