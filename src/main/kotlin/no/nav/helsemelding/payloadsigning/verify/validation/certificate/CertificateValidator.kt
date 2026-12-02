package no.nav.helsemelding.payloadsigning.verify.validation.certificate

import arrow.core.Either
import arrow.core.raise.either
import arrow.core.raise.ensure
import no.nav.helsemelding.payloadsigning.keystore.KeyStoreManager
import no.nav.helsemelding.payloadsigning.keystore.trustStoreConfig
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.util.isSelfSigned
import org.bouncycastle.asn1.x509.CRLDistPoint
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.slf4j.LoggerFactory
import java.security.Provider
import java.security.cert.CertPathBuilder
import java.security.cert.CertPathBuilderException
import java.security.cert.CertStore
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateNotYetValidException
import java.security.cert.CollectionCertStoreParameters
import java.security.cert.PKIXBuilderParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509CertSelector
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Date

class CertificateValidator(
    private val crlChecker: CRLChecker,
    trustStore: KeyStoreManager = KeyStoreManager(trustStoreConfig()),
    private val provider: Provider = BouncyCastleProvider()
) {
    private val logger = LoggerFactory.getLogger(CertificateValidator::class.java)
    private val trustedRootCertificates: Set<X509Certificate> = trustStore.getTrustedRootCerts()
    private val intermediateCertificates: Set<X509Certificate> = trustStore.getIntermediateCerts()

    suspend fun validateCertificate(certificate: X509Certificate): Either<VerificationError, Unit> = either {
        val selfSigned = Either.catch { isSelfSigned(certificate) }
            .mapLeft { VerificationError.Unexpected(it.message ?: "Could not read certificate issuer", it) }
            .bind()
        ensure(!selfSigned) {
            VerificationError.Certificate("Certificate is self-signed")
        }
        checkValidityAt(certificate, Instant.now()).bind()
        checkCertificateAgainstTrustedCa(certificate).bind()
        checkCRL(certificate).bind()
    }

    fun checkCertificateAgainstTrustedCa(certificate: X509Certificate): Either<VerificationError, Unit> = either {
        val (builder, pkixParams) = Either.catch {
            val selector = X509CertSelector()
            selector.certificate = certificate
            val trustAnchors = trustedRootCertificates.map {
                TrustAnchor(it, null)
            }.toSet()

            val params = PKIXBuilderParameters(trustAnchors, selector)
            params.isRevocationEnabled = false
            params.date = Date.from(Instant.now())

            val intermediateCertStore =
                CertStore.getInstance("Collection", CollectionCertStoreParameters(intermediateCertificates), provider)
            params.addCertStore(intermediateCertStore)

            CertPathBuilder.getInstance("PKIX", provider) to params
        }.mapLeft { VerificationError.Unexpected(it.message ?: "Could not initialize certificate validation", it) }
            .bind()
        Either.catch { builder.build(pkixParams) }
            .map { }
            .mapLeft { cause ->
                when (cause) {
                    is CertPathBuilderException -> VerificationError.Certificate(
                        "Certificate validation failed for certificate issued by <${certificate.issuerX500Principal.name}>",
                        cause
                    )
                    else -> VerificationError.Unexpected(cause.message ?: "Certificate validation failed", cause)
                }
            }.bind()
    }

    fun checkValidityAt(certificate: X509Certificate, instant: Instant): Either<VerificationError, Unit> =
        Either.catch {
            certificate.checkValidity(Date(instant.toEpochMilli()))
        }.mapLeft { cause ->
            when (cause) {
                is CertificateExpiredException -> VerificationError.Certificate(
                    "Certificate expired <${cause.message}>",
                    cause
                )
                is CertificateNotYetValidException -> VerificationError.Certificate(
                    "Certificate is not yet valid <${cause.message}>",
                    cause
                )
                else -> VerificationError.Unexpected(cause.message ?: "Could not check certificate validity", cause)
            }
        }

    suspend fun checkCRL(certificate: X509Certificate): Either<VerificationError, Unit> =
        crlChecker.getCRLRevocationInfo(certificate.issuerX500Principal.name, certificate.serialNumber).onLeft { failure ->
            if (failure !is VerificationError.Certificate) {
                val distributionPoint = Either.catch {
                    val crlDistributionPoint = certificate.getExtensionValue(Extension.cRLDistributionPoints.toString())
                    CRLDistPoint.getInstance(JcaX509ExtensionUtils.parseExtensionValue(crlDistributionPoint))
                }.getOrNull()
                if (distributionPoint != null) {
                    logger.warn("CRL check for $distributionPoint failed")
                } else {
                    logger.warn("CRL check failed for certificate <${certificate.serialNumber.toString(16)}>")
                }
            }
        }
}
