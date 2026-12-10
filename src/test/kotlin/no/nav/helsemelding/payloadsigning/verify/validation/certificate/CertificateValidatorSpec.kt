package no.nav.helsemelding.payloadsigning.verify.validation.certificate

import arrow.core.right
import io.kotest.assertions.arrow.core.shouldBeLeft
import io.kotest.assertions.arrow.core.shouldBeRight
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.StringSpec
import io.kotest.data.row
import io.kotest.matchers.string.shouldStartWith
import io.kotest.matchers.types.shouldBeInstanceOf
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import kotlinx.coroutines.CancellationException
import no.nav.helsemelding.payloadsigning.keystore.KeyStoreManager
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.testutils.createX509Certificate
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.testutils.CRLTestFactory
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.testutils.TestUtil
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.testutils.TestUtil.Companion.createInMemoryKeyStoreConfigMock
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Extension
import java.math.BigInteger
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateNotYetValidException
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Date
import javax.security.auth.x500.X500Principal

class CertificateValidatorSpec : StringSpec({

    val certificateValidator by lazy {
        val crlChecker = mockk<CRLChecker>()
        coEvery {
            crlChecker.getCRLRevocationInfo(any(), any())
        } returns Unit.right()
        CertificateValidator(crlChecker)
    }

    mapOf(
        "Certificate is self-signed fails" to row(TestUtil.selfSignedCertificate, "Certificate is self-signed"),
        "Certificate expired fails" to row(TestUtil.expiredCertificate, "Certificate expired"),
        "Valid certificate with unknown trust chain fails" to row(TestUtil.validCertificate, "Certificate validation failed")
    ).forEach { (name, case) ->
        name {
            val (certificate, errorMessage) = case
            certificateValidator.validateCertificate(certificate).shouldBeLeft()
                .shouldBeInstanceOf<VerificationError.Certificate> {
                    it.description shouldStartWith errorMessage
                }
        }
    }

    "Validation completes for a valid certificate with existing certificate" {
        certificateValidator.validateCertificate(certificate)
    }

    "Validation completes for a valid certificate" {
        val issuer = X500Name("CN=Trusted Test CA")
        val caKeyPair = CRLTestFactory.generateKeyPair()
        val caCertificate = CRLTestFactory.generateSelfSignedCaCertificate(issuer, caKeyPair)
        val trustStore = KeyStoreManager(createInMemoryKeyStoreConfigMock(mapOf("test-ca" to caCertificate)))
        val leaf = CRLTestFactory.generateLeafCertificate(issuer, X500Name("CN=Trusted Leaf"), BigInteger.ONE, caKeyPair)
        val crlChecker = mockk<CRLChecker> {
            coEvery { getCRLRevocationInfo(any(), any()) } returns Unit.right()
        }

        CertificateValidator(crlChecker, trustStore).validateCertificate(leaf).shouldBeRight(Unit)
    }

    "Check certificate with CRLChecker with CRL file" {
        val issuer = X500Name("CN=Test CA for revokering, O=Test Org, C=NO")
        val caKeyPair = CRLTestFactory.generateKeyPair()
        val caCertificate = CRLTestFactory.generateSelfSignedCaCertificate(issuer, caKeyPair)
        val keyStoreConfig = createInMemoryKeyStoreConfigMock(mapOf("test-ca" to caCertificate))
        val trustStore = KeyStoreManager(keyStoreConfig)
        val revokedCertificate = CRLTestFactory.generateLeafCertificate(
            issuer = issuer,
            subject = X500Name("CN=Revokert testsertifikat, O=Test Org, C=NO"),
            serialNumber = BigInteger.valueOf(1337),
            caKeyPair = caKeyPair
        )
        val now = Date()
        val crlFile = CRLTestFactory.generateCrl(
            issuer = issuer,
            signingKeyPair = caKeyPair,
            thisUpdate = Date(now.time - 60_000),
            nextUpdate = Date(now.time + 3_600_000),
            revoked = listOf(BigInteger.valueOf(1337) to now)
        )
        val crl = CRL(issuer, "url", crlFile, Instant.now())
        val crlRetriever = mockk<CRLRetriever>()
        coEvery { crlRetriever.updateAllCRLs() } returns listOf(crl)
        val crlChecker = CRLChecker(crlRetriever, trustStore)
        val sertifikatValidering = CertificateValidator(crlChecker)

        sertifikatValidering.checkCRL(revokedCertificate).shouldBeLeft()
            .shouldBeInstanceOf<VerificationError.Certificate> {
                it.description shouldStartWith "Certificate revoked"
            }
    }

    val trustStore = mockk<KeyStoreManager> {
        every { getTrustedRootCerts() } returns emptySet()
        every { getIntermediateCerts() } returns emptySet()
    }

    "checkValidityAt failures preserve their distinct descriptions" {
        val validator = CertificateValidator(mockk(), trustStore)
        val certificate = mockk<X509Certificate>()
        val expired = CertificateExpiredException("expiry")
        every { certificate.checkValidity(any()) } throws expired

        validator.checkValidityAt(certificate, Instant.now()).shouldBeLeft(
            VerificationError.Certificate("Certificate expired <expiry>", expired)
        )
        val future = CertificateNotYetValidException("future")
        every { certificate.checkValidity(any()) } throws future
        validator.checkValidityAt(certificate, Instant.now()).shouldBeLeft(
            VerificationError.Certificate("Certificate is not yet valid <future>", future)
        )

        val unexpected = IllegalStateException()
        every { certificate.checkValidity(any()) } throws unexpected
        validator.checkValidityAt(certificate, Instant.now()).shouldBeLeft(
            VerificationError.Unexpected("Could not check certificate validity", unexpected)
        )
    }

    "provider setup failure is should return VerificationError.Unexpected" {
        val validator = CertificateValidator(mockk(), trustStore)

        validator.checkCertificateAgainstTrustedCa(mockk(relaxed = true)).shouldBeLeft()
            .shouldBeInstanceOf<VerificationError.Unexpected>()
    }

    "CRL cancellation is not captured by certificate validation" {
        val checker = mockk<CRLChecker> {
            coEvery { getCRLRevocationInfo(any(), any()) } throws CancellationException("cancelled")
        }
        val certificate = mockk<X509Certificate> {
            every { issuerX500Principal } returns X500Principal("CN=Issuer")
            every { serialNumber } returns BigInteger.TEN
        }

        shouldThrow<CancellationException> { CertificateValidator(checker, trustStore).checkCRL(certificate) }
    }

    "CRL diagnostics cannot replace the original error and are skipped for certificate failures" {
        val checker = mockk<CRLChecker>()
        val issuer = X500Principal("CN=Issuer")
        val certificate = mockk<X509Certificate> {
            every { issuerX500Principal } returns issuer
            every { serialNumber } returns BigInteger.TEN
            every { getExtensionValue(Extension.cRLDistributionPoints.id) } returns byteArrayOf(1)
        }
        val validator = CertificateValidator(checker, trustStore)
        val crlError = VerificationError.Crl("The issuer's CRL is unavailable")
        val certificateError = VerificationError.Certificate("Certificate revoked")
        coEvery { checker.getCRLRevocationInfo(issuer.name, BigInteger.TEN) } returnsMany
            listOf(arrow.core.Either.Left(crlError), arrow.core.Either.Left(certificateError))

        validator.checkCRL(certificate).shouldBeLeft(crlError)
        verify(exactly = 1) { certificate.getExtensionValue(Extension.cRLDistributionPoints.id) }
        validator.checkCRL(certificate).shouldBeLeft(certificateError)
        verify(exactly = 1) { certificate.getExtensionValue(any()) }
    }
})

fun decodeBase64(base64String: ByteArray): ByteArray = java.util.Base64.getMimeDecoder().decode(base64String)

val certificate = createX509Certificate(
    decodeBase64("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".toByteArray())
)
