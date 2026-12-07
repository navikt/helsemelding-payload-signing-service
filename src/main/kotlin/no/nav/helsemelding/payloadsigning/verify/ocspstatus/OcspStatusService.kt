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
import org.bouncycastle.cert.ocsp.jcajce.JcaCertificateID
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder
import java.io.IOException
import java.security.cert.X509Certificate

private val log = KotlinLogging.logger {}

class OcspStatusService(
    val httpClient: HttpClient,
    val signingKeyStoreManager: KeyStoreManager,
    private val certificateAuthorities: List<CertificateAuthority>,
    private val businessPolicies: BusinessCertificatePolicies,
    private val seid2OrganizationIdentifierOid: String,
    private val organizationNumberDnSearchOrder: List<String>,
    private val trustStore: KeyStoreManager = KeyStoreManager(config().trustStore)
) {
    private val bcProvider = BouncyCastleProvider()

    private fun createOCSPRequest(
        certificateFromSignature: X509Certificate,
        ocspResponderCertificate: X509Certificate,
        certificateType: CertificateType
    ): Either<VerificationError, OCSPReq> = either {
        val extensionsGenerator = ExtensionsGenerator()
        val chainAndProvider = Either.catch {
            signingKeyStoreManager.getCertificateChain(certificateFromSignature.issuerX500Principal.name) to
                X500Name(ocspResponderCertificate.subjectX500Principal.name)
        }.mapLeft { requestFailure(it) }.bind()
        extensionsGenerator.addServiceLocator(certificateFromSignature, chainAndProvider.second, chainAndProvider.first)
            .mapLeft { requestFailure(it.cause) }.bind()
        Either.catch {
            if (certificateType == CertificateType.PERSONAL) extensionsGenerator.addSsnExtension()
            extensionsGenerator.addNonceExtension()
            val requestorSignDetails = signingKeyStoreManager.getKeyForIssuer(ocspResponderCertificate.issuerX500Principal)
            OCSPReqBuilder().apply {
                setRequestExtensions(extensionsGenerator.generate())
                setRequestorName(GeneralName(GeneralName.directoryName, requestorSignDetails.second.subjectX500Principal.name))
                val digCalcProv = JcaDigestCalculatorProviderBuilder().setProvider(bcProvider).build()
                addRequest(
                    JcaCertificateID(
                        digCalcProv.get(CertificateID.HASH_SHA1),
                        ocspResponderCertificate,
                        certificateFromSignature.serialNumber
                    )
                )
            }.build(
                JcaContentSignerBuilder("SHA256WITHRSAENCRYPTION").setProvider(bcProvider).build(requestorSignDetails.first),
                signingKeyStoreManager.getCertificateChain(signingKeyStoreManager.getCertificateAlias(requestorSignDetails.second))
            ).also { log.debug { "OCSP Request created" } }
        }.mapLeft { requestFailure(it) }.bind()
    }

    private fun requestFailure(cause: Throwable?): VerificationError =
        VerificationError.OcspValidation("Failed to create OCSP request", cause)

    private fun getOcspResponderCertificate(certificateIssuer: String): Either<VerificationError, X509Certificate> = either {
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

    suspend fun getOCSPStatus(certificate: X509Certificate): Either<VerificationError, CertificateInfo> = either {
        val certificateIssuer = certificateMetadata { certificate.issuerX500Principal.name }.bind()
        val ocspResponderCertificate = getOcspResponderCertificate(certificateIssuer).bind()
        val certificateType = businessPolicies.typeOf(certificate).mapLeft { requestFailure(it.cause) }.bind()
        val request = createOCSPRequest(certificate, ocspResponderCertificate, certificateType).bind()
        val responderName = certificateMetadata { ocspResponderCertificate.subjectX500Principal.name }.bind()
        log.debug { "Checking certificateAuthorities for: $responderName" }
        val ocspUrl = certificateMetadata {
            certificateAuthorities.firstOrNull {
                log.debug { "Checking: ${it.dn}" }
                X500Name(it.dn) == X500Name(responderName)
            }?.ocspUrl
        }.bind()
        ensureNotNull(ocspUrl) { VerificationError.OcspValidation("$responderName not found in CA-list config.") }
        val encoded = certificateMetadata { request.encoded }.bind()
        val response = postOCSPRequest(ocspUrl, encoded).bind()
        val requestNonce = certificateMetadata { request.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce) }.bind()
        val basicResponse = validateOcspResponse(response, requestNonce, ocspResponderCertificate).bind()
        val ssn = getSSN(basicResponse).bind()
        if (certificateType == CertificateType.PERSONAL) validateNin(ssn).bind()
        val singleResponse = certificateMetadata { basicResponse.responses[0] }.bind()
        createCertificateInfoFromOCSPResponse(
            certificate, singleResponse, ssn, certificateType, seid2OrganizationIdentifierOid, organizationNumberDnSearchOrder
        ).bind()
    }

    internal fun validateNin(nin: String): Either<VerificationError, Unit> = either {
        ensure(nin.isNotBlank()) { VerificationError.OcspValidation("OCSP national identity number is blank") }
    }

    internal fun validateOcspResponse(
        response: OCSPResp,
        requestNonce: Extension?,
        ocspResponderCertificate: X509Certificate
    ): Either<VerificationError, BasicOCSPResp> = either {
        val status = certificateMetadata { response.status }.bind()
        ensure(status == OCSPResponseStatus.SUCCESSFUL) {
            VerificationError.OcspValidation("OCSP request failed with status ${OCSPResponseStatus.getInstance(status)}")
        }
        log.info { "OCSP Request successful" }
        val basicResponse = getBasicOCSPResp(response).bind()
        val responseNonce = certificateMetadata { basicResponse.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce) }.bind()
        ensure(requestNonce != null && requestNonce == responseNonce) {
            VerificationError.OcspValidation("OCSP response nonce failed to validate")
        }
        val certificates = certificateMetadata { basicResponse.certs }.bind()
        verifyOCSPCerts(basicResponse, certificates, ocspResponderCertificate).bind()
        val responses = certificateMetadata { basicResponse.responses }.bind()
        ensure(responses.size == 1) {
            VerificationError.OcspValidation("OCSP response included wrong number of status, expected one")
        }
        basicResponse
    }

    private fun verifyOCSPCerts(
        basicOCSPResponse: BasicOCSPResp,
        certificates: Array<X509CertificateHolder>,
        ocspResponderCertificate: X509Certificate
    ): Either<VerificationError, Unit> {
        val result: Either<VerificationError, Unit> = either {
            val contentVerifierProviderBuilder = JcaContentVerifierProviderBuilder()
            val verifier = if (certificates.isEmpty()) {
                certificateMetadata { contentVerifierProviderBuilder.build(ocspResponderCertificate) }.bind()
            } else {
                val cert = certificates[0]
                val provider = certificateMetadata { X500Name(ocspResponderCertificate.subjectX500Principal.name) }.bind()
                verifyProvider(cert, provider).bind()
                certificateMetadata { contentVerifierProviderBuilder.build(cert) }.bind()
            }
            val valid = certificateMetadata { basicOCSPResponse.isSignatureValid(verifier) }.bind()
            ensure(valid) { VerificationError.OcspValidation("OCSP response failed to verify") }
        }
        return result.mapLeft {
            VerificationError.OcspValidation(
                "OCSP response validation failed",
                it.cause ?: IllegalStateException(it.description)
            )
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
