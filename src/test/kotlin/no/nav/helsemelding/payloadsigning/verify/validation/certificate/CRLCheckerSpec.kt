package no.nav.helsemelding.payloadsigning.verify.validation.certificate

import arrow.core.Either
import arrow.core.left
import io.kotest.assertions.arrow.core.shouldBeLeft
import io.kotest.assertions.arrow.core.shouldBeRight
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.runs
import io.mockk.verify
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeout
import no.nav.helsemelding.payloadsigning.keystore.KeyStoreManager
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.testutils.CRLTestFactory
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.testutils.TestUtil.Companion.createInMemoryKeyStoreConfigMock
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.CRLReason
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.math.BigInteger
import java.security.cert.X509CRL
import java.security.cert.X509CRLEntry
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Date
import javax.security.auth.x500.X500Principal
import kotlin.time.Duration.Companion.milliseconds

class CRLCheckerSpec : StringSpec({

    val issuer = X500Name("CN=Test CA, O=Test Org, C=NO")
    val caKeyPair = CRLTestFactory.generateKeyPair()
    val caCertificate = CRLTestFactory.generateSelfSignedCaCertificate(issuer, caKeyPair)
    val keyStoreConfig = createInMemoryKeyStoreConfigMock(mapOf("test-ca" to caCertificate))
    val trustStore = KeyStoreManager(keyStoreConfig)

    fun buildRetriever(crl: CRL, updateCRLFails: Boolean = false): CRLRetriever {
        val retriever = mockk<CRLRetriever>()
        coEvery { retriever.updateAllCRLs() } returns listOf(crl)
        if (updateCRLFails) {
            coEvery { retriever.updateCRL(any()) } returns VerificationError.Crl("Network error").left()
        }
        return retriever
    }

    "A correctly signed CRL with no revoked certificates passes validation" {
        val now = Date()
        val crlFile = CRLTestFactory.generateCrl(
            issuer = issuer,
            signingKeyPair = caKeyPair,
            thisUpdate = Date(now.time - 60_000),
            nextUpdate = Date(now.time + 3_600_000)
        )
        val crl = CRL(issuer, "url", crlFile, Instant.now())
        val checker = CRLChecker(buildRetriever(crl), trustStore)

        checker.getCRLRevocationInfo(issuer.toString(), BigInteger.valueOf(123)).shouldBeRight()
    }

    "A correctly signed CRL with revoked certificate returns a certificate revoked error" {
        val now = Date()
        val revokedSerial = BigInteger.valueOf(42)
        val crlFile = CRLTestFactory.generateCrl(
            issuer = issuer,
            signingKeyPair = caKeyPair,
            thisUpdate = Date(now.time - 60_000),
            nextUpdate = Date(now.time + 3_600_000),
            revoked = listOf(revokedSerial to Date())
        )
        val crl = CRL(issuer, "url", crlFile, Instant.now())
        val checker = CRLChecker(buildRetriever(crl), trustStore)

        checker.getCRLRevocationInfo(issuer.toString(), revokedSerial).shouldBeLeft()
            .shouldBeInstanceOf<VerificationError.Certificate> {
                it.description shouldContain "Certificate revoked"
            }
    }

    "Certificate hold returns a CRL error instead of a certificate error" {
        val now = Date()
        val revokedSerial = BigInteger.valueOf(42)
        val crlFile = CRLTestFactory.generateCrl(
            issuer = issuer,
            signingKeyPair = caKeyPair,
            thisUpdate = Date(now.time - 60_000),
            nextUpdate = Date(now.time + 3_600_000),
            revoked = listOf(revokedSerial to now),
            revocationReason = CRLReason.certificateHold
        )
        val checker = CRLChecker(buildRetriever(CRL(issuer, "url", crlFile)), trustStore)

        checker.getCRLRevocationInfo(issuer.toString(), revokedSerial).shouldBeLeft()
            .shouldBeInstanceOf<VerificationError.Crl> {
                it.description shouldContain "CERTIFICATE_HOLD"
            }
    }

    "A CRL signed with the wrong CA key fails signature verification" {
        val now = Date()
        val otherKeyPair = CRLTestFactory.generateKeyPair()
        val crlFile = CRLTestFactory.generateCrl(
            issuer = issuer,
            signingKeyPair = otherKeyPair, // signed with the wrong key
            thisUpdate = Date(now.time - 60_000),
            nextUpdate = Date(now.time + 3_600_000)
        )
        val crl = CRL(issuer, "url", crlFile, Instant.now())
        val checker = CRLChecker(buildRetriever(crl), trustStore)

        checker.getCRLRevocationInfo(issuer.toString(), BigInteger.valueOf(1)).shouldBeLeft()
            .shouldBeInstanceOf<VerificationError.Crl> {
                it.description shouldContain "Could not verify"
            }
    }

    "An expired CRL is rejected even when the refresh fails" {
        val now = Date()
        val crlFile = CRLTestFactory.generateCrl(
            issuer = issuer,
            signingKeyPair = caKeyPair,
            thisUpdate = Date(now.time - 7_200_000),
            nextUpdate = Date(now.time - 3_600_000) // expired
        )
        val crl = CRL(issuer, "url", crlFile, Instant.now())
        val retriever = buildRetriever(crl, updateCRLFails = true)
        val checker = CRLChecker(retriever, trustStore)

        checker.getCRLRevocationInfo(issuer.toString(), BigInteger.valueOf(1)).shouldBeLeft()
            .shouldBeInstanceOf<VerificationError.Crl> {
                it.description shouldContain "expired"
            }
    }

    "A CRL with a future thisUpdate is rejected" {
        val now = Date()
        val crlFile = CRLTestFactory.generateCrl(
            issuer = issuer,
            signingKeyPair = caKeyPair,
            thisUpdate = Date(now.time + 3_600_000), // not yet valid
            nextUpdate = Date(now.time + 7_200_000)
        )
        val crl = CRL(issuer, "url", crlFile, Instant.now())
        val checker = CRLChecker(buildRetriever(crl), trustStore)

        checker.getCRLRevocationInfo(issuer.toString(), BigInteger.valueOf(1)).shouldBeLeft()
            .shouldBeInstanceOf<VerificationError.Crl> {
                it.description shouldContain "not yet valid"
            }
    }

    "A still-valid CRL is used when the refresh fails" {
        val now = Date()
        val crlFile = CRLTestFactory.generateCrl(
            issuer = issuer,
            signingKeyPair = caKeyPair,
            thisUpdate = Date(now.time - 60_000),
            nextUpdate = Date(now.time + 3_600_000) // still valid
        )
        // The cached entry is old enough to trigger a refresh (> crlMaximumAgeInSeconds),
        // but the CRL is still within its validity period.
        val crl = CRL(issuer, "url", crlFile, Instant.now().minusSeconds(7_200))
        val retriever = buildRetriever(crl, updateCRLFails = true)
        val checker = CRLChecker(retriever, trustStore)

        checker.getCRLRevocationInfo(issuer.toString(), BigInteger.valueOf(1)).shouldBeRight()
    }

    val issuerCnOnly = "CN=Issuer"
    val serial = BigInteger.TEN

    fun file(name: String = issuerCnOnly, expires: Instant = Instant.now().plusSeconds(3600)): X509CRL = mockk {
        every { issuerX500Principal } returns X500Principal(name)
        every { thisUpdate } returns Date.from(Instant.now().minusSeconds(60))
        every { nextUpdate } returns Date.from(expires)
        every { verify(any(), any<String>()) } just runs
        every { getRevokedCertificate(any<BigInteger>()) } returns null
    }

    fun checker(retriever: CRLRetriever, vararg names: String, clock: Clock = Clock.systemUTC()): CRLChecker {
        val certificates = names.map { name ->
            mockk<X509Certificate> {
                every { subjectX500Principal } returns X500Principal(name)
                every { publicKey } returns mockk()
            }
        }.toSet()
        val trustStore = mockk<KeyStoreManager> {
            every { getTrustedRootCerts() } returns certificates
            every { getIntermediateCerts() } returns emptySet()
        }
        return CRLChecker(retriever, trustStore, BouncyCastleProvider(), clock)
    }

    "one invalid initial issuer does not disable a healthy issuer or trigger reinitialization" {
        val badIssuer = "CN=Other"
        val bad = CRL(X500Name(badIssuer), "bad", file())
        val healthy = CRL(X500Name(issuerCnOnly), "good", file())
        val retriever = mockk<CRLRetriever> {
            coEvery { updateAllCRLs() } returns listOf(bad, healthy)
        }
        val checker = checker(retriever, issuerCnOnly, badIssuer)

        checker.getCRLRevocationInfo(issuerCnOnly, serial) shouldBe Either.Right(Unit)
        val failure = checker.getCRLRevocationInfo(badIssuer, serial).shouldBeLeft()
        failure.shouldBeInstanceOf<VerificationError.Crl>()
        checker.getCRLRevocationInfo(badIssuer, serial).shouldBeLeft(failure)
        checker.getCRLRevocationInfo(issuerCnOnly, serial) shouldBe Either.Right(Unit)
        coVerify(exactly = 1) { retriever.updateAllCRLs() }
        coVerify(exactly = 0) { retriever.updateCRL(any()) }
    }

    "a failed refresh retains a valid cached file and timestamp" {
        val cached = file()
        val updated = Instant.now().minusSeconds(7200)
        val entry = CRL(X500Name(issuerCnOnly), "url", cached, updated)
        val retriever = mockk<CRLRetriever> {
            coEvery { updateAllCRLs() } returns listOf(entry)
            coEvery { updateCRL("url") } returns Either.Left(VerificationError.Crl("unavailable"))
        }

        val checker = checker(retriever, issuerCnOnly)
        repeat(2) { checker.getCRLRevocationInfo(issuerCnOnly, serial).shouldBeRight(Unit) }
        verify(exactly = 2) { cached.getRevokedCertificate(serial) }
        coVerify(exactly = 2) { retriever.updateCRL("url") }
    }

    "a downloaded CRL replaces no cache state until validation succeeds" {
        val cached = file()
        val updated = Instant.now().minusSeconds(7200)
        val entry = CRL(X500Name(issuerCnOnly), "url", cached, updated)
        val retriever = mockk<CRLRetriever> {
            coEvery { updateAllCRLs() } returns listOf(entry)
            coEvery { updateCRL("url") } returns Either.Right(file("CN=Wrong"))
        }

        val checker = checker(retriever, issuerCnOnly)
        repeat(2) { checker.getCRLRevocationInfo(issuerCnOnly, serial).shouldBeRight(Unit) }
        verify(exactly = 2) { cached.getRevokedCertificate(serial) }
        coVerify(exactly = 2) { retriever.updateCRL("url") }
    }

    "failed refresh cannot make an expired cached file usable" {
        val expired = file(expires = Instant.now().minusSeconds(120))
        val entry = CRL(X500Name(issuerCnOnly), "url", expired)
        val retriever = mockk<CRLRetriever> {
            coEvery { updateAllCRLs() } returns listOf(entry)
            coEvery { updateCRL("url") } returns Either.Left(VerificationError.Crl("unavailable"))
        }

        val result = checker(retriever, issuerCnOnly).getCRLRevocationInfo(issuerCnOnly, serial)
        result.shouldBeLeft().shouldBeInstanceOf<VerificationError.Crl>().description
            .startsWith("CRL for $issuerCnOnly has expired") shouldBe true
        verify(exactly = 0) { expired.getRevokedCertificate(serial) }
    }

    "successful refresh clears a cached validation error" {
        val fresh = file()
        val entry = CRL(X500Name(issuerCnOnly), "url", file(expires = Instant.now().minusSeconds(120)))
        val retriever = mockk<CRLRetriever> {
            coEvery { updateAllCRLs() } returns listOf(entry)
            coEvery { updateCRL("url") } returns Either.Right(fresh)
        }

        val checker = checker(retriever, issuerCnOnly)
        repeat(2) { checker.getCRLRevocationInfo(issuerCnOnly, serial).shouldBeRight(Unit) }
        verify(exactly = 2) { fresh.getRevokedCertificate(serial) }
        coVerify(exactly = 1) { retriever.updateCRL("url") }
    }

    "CRL refresh starts at the exact age limit while the exact validity endpoints are accepted" {
        val now = Instant.parse("2026-01-01T00:00:00Z")
        val crl = file(expires = now)
        every { crl.thisUpdate } returns Date.from(now)

        for (ageInMs in listOf(3_599_999L, 3_600_000L)) {
            val entry = CRL(X500Name(issuerCnOnly), "url", crl, now.minusMillis(ageInMs))
            val retriever = mockk<CRLRetriever> {
                coEvery { updateAllCRLs() } returns listOf(entry)
                coEvery { updateCRL("url") } returns Either.Left(VerificationError.Crl("unavailable"))
            }
            val checker = checker(retriever, issuerCnOnly, clock = Clock.fixed(now, ZoneOffset.UTC))

            checker.getCRLRevocationInfo(issuerCnOnly, serial).shouldBeRight(Unit)
            coVerify(exactly = if (ageInMs == 3_600_000L) 1 else 0) { retriever.updateCRL("url") }
        }
    }

    "hold and other revocations retain different classifications" {
        val crl = file()
        val revoked = mockk<X509CRLEntry> {
            every { revocationReason } returns java.security.cert.CRLReason.CERTIFICATE_HOLD
            every { revocationDate } returns Date(0)
        }
        every { crl.getRevokedCertificate(serial) } returns revoked
        val retriever = mockk<CRLRetriever> {
            coEvery { updateAllCRLs() } returns listOf(CRL(X500Name(issuerCnOnly), "url", crl))
        }
        val checker = checker(retriever, issuerCnOnly)

        checker.getCRLRevocationInfo(issuerCnOnly, serial).shouldBeLeft()
            .shouldBeInstanceOf<VerificationError.Crl>()
        every { revoked.revocationReason } returns java.security.cert.CRLReason.KEY_COMPROMISE
        checker.getCRLRevocationInfo(issuerCnOnly, serial).shouldBeLeft()
            .shouldBeInstanceOf<VerificationError.Certificate>()
    }

    "concurrent lookups share initialization and recheck freshness under the issuer lock" {
        val entry = CRL(X500Name(issuerCnOnly), "url", file(), Instant.now().minusSeconds(7200))
        val refreshed = file()
        val retriever = mockk<CRLRetriever> {
            coEvery { updateAllCRLs() } coAnswers {
                delay(20.milliseconds)
                listOf(entry)
            }
            coEvery { updateCRL("url") } coAnswers {
                delay(20.milliseconds)
                Either.Right(refreshed)
            }
        }
        val checker = checker(retriever, issuerCnOnly)

        coroutineScope {
            List(8) { async { checker.getCRLRevocationInfo(issuerCnOnly, serial) } }.awaitAll()
        }.forEach { it shouldBe Either.Right(Unit) }
        coVerify(exactly = 1) { retriever.updateAllCRLs() }
        coVerify(exactly = 1) { retriever.updateCRL("url") }
    }

    "a blocked refresh for one issuer does not block another issuer" {
        val issuerA = "CN=Issuer A"
        val issuerB = "CN=Issuer B"
        val enteredA = CompletableDeferred<Unit>()
        val releaseA = CompletableDeferred<Unit>()
        val retriever = mockk<CRLRetriever> {
            coEvery { updateAllCRLs() } returns listOf(CRL(X500Name(issuerA), "a", null), CRL(X500Name(issuerB), "b", null))
            coEvery { updateCRL("a") } coAnswers {
                enteredA.complete(Unit)
                releaseA.await()
                Either.Right(file(issuerA))
            }
            coEvery { updateCRL("b") } answers { Either.Right(file(issuerB)) }
        }
        val checker = checker(retriever, issuerA, issuerB)

        coroutineScope {
            val lookupA = async { checker.getCRLRevocationInfo(issuerA, serial) }
            try {
                // FIXME: Legacy Long overload can be converted to Duration
                withTimeout(5_000) {
                    enteredA.await()
                    checker.getCRLRevocationInfo(issuerB, serial).shouldBeRight(Unit)
                    lookupA.isCompleted shouldBe false
                }
            } finally {
                releaseA.complete(Unit)
            }
            lookupA.await().shouldBeRight(Unit)
        }
    }

    "cancellation during initialization escapes and does not cache a miss" {
        val retriever = mockk<CRLRetriever> {
            coEvery { updateAllCRLs() } throws CancellationException("cancelled")
        }
        val checker = checker(retriever, issuerCnOnly)

        shouldThrow<CancellationException> { checker.getCRLRevocationInfo(issuerCnOnly, serial) }
        coEvery { retriever.updateAllCRLs() } returns listOf(CRL(X500Name(issuerCnOnly), "url", file()))
        checker.getCRLRevocationInfo(issuerCnOnly, serial) shouldBe Either.Right(Unit)
        coVerify(exactly = 2) { retriever.updateAllCRLs() }
    }

    "cancellation during refresh escapes without changing the cached entry" {
        val cached = file()
        val updated = Instant.now().minusSeconds(7200)
        val entry = CRL(X500Name(issuerCnOnly), "url", cached, updated)
        val retriever = mockk<CRLRetriever> {
            coEvery { updateAllCRLs() } returns listOf(entry)
            coEvery { updateCRL("url") } throws CancellationException("cancelled")
        }
        val checker = checker(retriever, issuerCnOnly)

        shouldThrow<CancellationException> { checker.getCRLRevocationInfo(issuerCnOnly, serial) }
        coEvery { retriever.updateCRL("url") } returns Either.Left(VerificationError.Crl("unavailable"))
        checker.getCRLRevocationInfo(issuerCnOnly, serial) shouldBe Either.Right(Unit)
        coVerify(exactly = 2) { retriever.updateCRL("url") }
        verify(exactly = 1) { cached.getRevokedCertificate(serial) }
    }
})
