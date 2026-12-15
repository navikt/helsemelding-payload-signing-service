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
import javax.security.auth.x500.X500Principal
import kotlin.time.Clock
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes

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
        val certificate = createX509Certificate(
            CertificateValidatorSpec::class.java.classLoader
                .getResource("certificates/nav-test-organization.pem")!!.readBytes()
        )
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
        val now = Clock.System.now()
        val crlFile = CRLTestFactory.generateCrl(
            issuer = issuer,
            signingKeyPair = caKeyPair,
            thisUpdate = now - 1.minutes,
            nextUpdate = now + 1.hours,
            revoked = listOf(BigInteger.valueOf(1337) to now)
        )
        val crl = CRL(issuer, "url", crlFile, now)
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

        val now = Clock.System.now()
        validator.checkValidityAt(certificate, now).shouldBeLeft(
            VerificationError.Certificate("Certificate expired <expiry>", expired)
        )
        val future = CertificateNotYetValidException("future")
        every { certificate.checkValidity(any()) } throws future
        validator.checkValidityAt(certificate, now).shouldBeLeft(
            VerificationError.Certificate("Certificate is not yet valid <future>", future)
        )

        val unexpected = IllegalStateException()
        every { certificate.checkValidity(any()) } throws unexpected
        validator.checkValidityAt(certificate, now).shouldBeLeft(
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
