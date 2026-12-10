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

class OcspStatusService(
    val httpClient: HttpClient,
    val signingKeyStoreManager: KeyStoreManager,
    private val certificateAuthorities: List<CertificateAuthority>,
    private val metadataReader: CertificateMetadataReader,
    private val trustStore: KeyStoreManager = KeyStoreManager(config().trustStore)
) {
    private val bcProvider = BouncyCastleProvider()

    private fun createOCSPRequest(
        subjectCertificate: X509Certificate,
        issuerCertificate: X509Certificate,
        certificateType: CertificateType
    ): Either<VerificationError, OCSPReq> = either {
        val extensions = requestExtensions(subjectCertificate, issuerCertificate, certificateType).bind()
        Either.catch { buildSignedRequest(subjectCertificate, issuerCertificate, extensions) }
            .mapLeft(::requestFailure).bind()
    }

    private fun requestExtensions(
        subjectCertificate: X509Certificate,
        issuerCertificate: X509Certificate,
        certificateType: CertificateType
    ): Either<VerificationError, ExtensionsGenerator> = either {
        val (issuerChain, issuerName) = Either.catch {
            signingKeyStoreManager.getCertificateChain(subjectCertificate.issuerX500Principal.name) to
                X500Name(issuerCertificate.subjectX500Principal.name)
        }.mapLeft(::requestFailure).bind()
        val extensions = ExtensionsGenerator()
        extensions.addServiceLocator(subjectCertificate, issuerName, issuerChain).mapLeft { requestFailure(it.cause) }.bind()
        Either.catch {
            if (certificateType == CertificateType.PERSONAL) extensions.addSsnExtension()
            extensions.addNonceExtension()
        }.mapLeft(::requestFailure).bind()
        extensions
    }

    // FIXME: Change to use Either.catch
    private fun buildSignedRequest(
        subjectCertificate: X509Certificate,
        issuerCertificate: X509Certificate,
        extensions: ExtensionsGenerator
    ): OCSPReq {
        val (requestSigningKey, requestSigningCertificate) = signingKeyStoreManager.getKeyForIssuer(issuerCertificate.issuerX500Principal)
        val builder = OCSPReqBuilder()
        builder.setRequestExtensions(extensions.generate())
        builder.setRequestorName(GeneralName(GeneralName.directoryName, requestSigningCertificate.subjectX500Principal.name))
        val digests = JcaDigestCalculatorProviderBuilder().setProvider(bcProvider).build()
        builder.addRequest(JcaCertificateID(digests.get(CertificateID.HASH_SHA1), issuerCertificate, subjectCertificate.serialNumber))
        val signer = JcaContentSignerBuilder("SHA256WITHRSAENCRYPTION").setProvider(bcProvider).build(requestSigningKey)
        val signingChain = signingKeyStoreManager.getCertificateChain(signingKeyStoreManager.getCertificateAlias(requestSigningCertificate))
        return builder.build(signer, signingChain).also { log.debug { "OCSP Request created" } }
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
        }.mapLeft {
            // FIXME: Make a new method for this
            VerificationError.OcspUnavailable(
                if (it is IOException) {
                    "Failed to create OCSP response"
                } else {
                    "Unknown error during OCSP request. The OCSP endpoint may be down"
                },
                it
            )
        }
    }

    suspend fun getOCSPStatus(certificate: X509Certificate): Either<VerificationError, CertificateInfo> =
        getOCSPStatus(certificate) { metadataReader.typeOf(certificate) }

    internal suspend fun getOCSPStatusFor(classified: ClassifiedCertificate): Either<VerificationError, CertificateInfo> =
        getOCSPStatus(classified.certificate) { classified.typeFor(metadataReader) }

    // FIXME: Look into if it's possible to group some of these for an easier overview
    private suspend fun getOCSPStatus(
        certificate: X509Certificate,
        readType: () -> Either<VerificationError, CertificateType>
    ): Either<VerificationError, CertificateInfo> = either {
        val certificateIssuer = certificateMetadata { certificate.issuerX500Principal.name }.bind()
        val issuerCertificate = findIssuerCertificate(certificateIssuer).bind()
        val certificateType = readType().mapLeft { requestFailure(it.cause) }.bind()
        val request = createOCSPRequest(certificate, issuerCertificate, certificateType).bind()
        val ocspUrl = endpointFor(issuerCertificate).bind()
        val encoded = certificateMetadata { request.encoded }.bind()
        val response = postOCSPRequest(ocspUrl, encoded).bind()
        val requestNonce = certificateMetadata { request.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce) }.bind()
        val validatedResponse = validateOcspResponse(response, requestNonce, issuerCertificate).bind()
        val ssn = getSSN(validatedResponse).bind()
        if (certificateType == CertificateType.PERSONAL) validateNin(ssn).bind()
        createCertificateInfoFromOCSPResponse(certificate, validatedResponse.single, ssn, certificateType, metadataReader).bind()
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
        val status = certificateMetadata { response.status }.bind()
        // FIXME: Move this to its own method
        ensure(status == OCSPResponseStatus.SUCCESSFUL) {
            VerificationError.OcspValidation("OCSP request failed with status ${OCSPResponseStatus.getInstance(status)}")
        }
        log.info { "OCSP Request successful" }
        val basicResponse = getBasicOCSPResp(response).bind()
        val responseNonce = certificateMetadata { basicResponse.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce) }.bind()
        // FIXME: Move this to its own method
        ensure(requestNonce != null && requestNonce == responseNonce) {
            VerificationError.OcspValidation("OCSP response nonce failed to validate")
        }
        val certificates = certificateMetadata { basicResponse.certs }.bind()
        verifyOCSPCerts(basicResponse, certificates, issuerCertificate).bind()
        val responses = certificateMetadata { basicResponse.responses }.bind()
        // FIXME: Move this to its own method
        ensure(responses.size == 1) {
            VerificationError.OcspValidation("OCSP response included wrong number of status, expected one")
        }
        ValidatedOcspResponse(basicResponse, responses.single())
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
