package no.nav.helsemelding.payloadsigning.verify.validation.certificate

import arrow.core.Either
import arrow.core.raise.either
import arrow.core.raise.ensure
import arrow.core.raise.ensureNotNull
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import no.nav.helsemelding.payloadsigning.config
import no.nav.helsemelding.payloadsigning.keystore.KeyStoreManager
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.util.atMillisecondPrecision
import no.nav.helsemelding.payloadsigning.verify.util.toKotlinInstant
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.slf4j.LoggerFactory
import java.math.BigInteger
import java.security.Provider
import java.security.cert.CRLReason
import java.security.cert.X509CRL
import java.security.cert.X509CRLEntry
import java.security.cert.X509Certificate
import kotlin.time.Clock
import kotlin.time.Duration.Companion.hours
import kotlin.time.Instant

class CRLChecker internal constructor(
    private val crlRetriever: CRLRetriever,
    trustStore: KeyStoreManager,
    private val provider: Provider,
    private val clock: Clock
) {
    constructor(
        crlRetriever: CRLRetriever,
        trustStore: KeyStoreManager = KeyStoreManager(config().trustStore),
        provider: Provider = BouncyCastleProvider()
    ) : this(crlRetriever, trustStore, provider, Clock.System)

    private class CachedIssuer(val name: X500Name, val url: String, var snapshot: Snapshot) {
        val refreshLock = Mutex()
    }
    private data class Snapshot(val file: X509CRL?, val updated: Instant, val validationError: VerificationError.Crl? = null)

    private val log = LoggerFactory.getLogger(CRLChecker::class.java)
    private val crlMaximumAge = 1.hours
    private val trustedCertificates: Set<X509Certificate> =
        trustStore.getTrustedRootCerts() + trustStore.getIntermediateCerts()

    @Volatile
    private var crlList: List<CachedIssuer>? = null
    private val initLock = Mutex()

    private suspend fun getCrlList(): List<CachedIssuer> {
        crlList?.let { return it }
        return initLock.withLock {
            crlList ?: crlRetriever.updateAllCRLs().map(::initializeCache).also { crlList = it }
        }
    }

    private fun initializeCache(crl: CRL): CachedIssuer {
        val file = crl.file
        val error = if (file == null) {
            crl.validationError
        } else {
            validateCRL(crl.x500Name, file).fold(
                ifLeft = {
                    log.warn("CRL validation for ${crl.x500Name} failed at startup!")
                    it
                },
                ifRight = { null }
            )
        }
        return CachedIssuer(crl.x500Name, crl.url, Snapshot(file, crl.updated, error))
    }

    suspend fun getCRLRevocationInfo(issuer: String, serialNumber: BigInteger): Either<VerificationError, Unit> = either {
        val issuerName = parseIssuerName(issuer).bind()
        val crl = getCRLFile(issuerName).bind()
        val entry = findRevocationEntry(crl, issuerName, serialNumber).bind()
        if (entry != null) raise(revocationError(serialNumber, entry))
    }

    private fun parseIssuerName(issuer: String): Either<VerificationError.Unexpected, X500Name> =
        Either.catch { X500Name(issuer) }
            .mapLeft { VerificationError.Unexpected(it.message ?: "Invalid certificate issuer", it) }

    private fun findRevocationEntry(
        crl: X509CRL,
        issuer: X500Name,
        serialNumber: BigInteger
    ): Either<VerificationError.Crl, X509CRLEntry?> =
        Either.catch { crl.getRevokedCertificate(serialNumber) }
            .mapLeft { VerificationError.Crl("Could not read CRL for $issuer", it) }

    private fun revocationError(serialNumber: BigInteger, entry: X509CRLEntry): VerificationError {
        val reason = entry.revocationReason
        val message = "Certificate revoked: serial number <$serialNumber> revoked with reason <$reason> at <${entry.revocationDate}>"
        return when (reason) {
            CRLReason.CERTIFICATE_HOLD -> VerificationError.Crl(message)
            else -> VerificationError.Certificate(message)
        }
    }

    private suspend fun getCRLFile(issuer: X500Name): Either<VerificationError, X509CRL> = either {
        val cachedIssuer = findCachedIssuer(issuer).bind()
        cachedIssuer.refreshLock.withLock {
            refreshIfNeeded(cachedIssuer)
            validatedCachedFile(cachedIssuer, issuer).bind()
        }
    }

    private suspend fun findCachedIssuer(issuer: X500Name): Either<VerificationError, CachedIssuer> = either {
        val entries = Either.catch { getCrlList() }
            .mapLeft { VerificationError.Unexpected(it.message ?: "Could not initialize CRLs", it) }
            .bind()
        ensureNotNull(entries.firstOrNull { it.name == issuer }) {
            VerificationError.Crl("Issuer $issuer is not supported. Add the issuer to the CRL list to support it")
        }
    }

    private suspend fun refreshIfNeeded(cachedIssuer: CachedIssuer) {
        if (needsUpdate(cachedIssuer.snapshot)) {
            refresh(cachedIssuer).onRight { cachedIssuer.snapshot = it }
        }
    }

    private fun validatedCachedFile(cachedIssuer: CachedIssuer, requestedIssuer: X500Name): Either<VerificationError.Crl, X509CRL> = either {
        val snapshot = cachedIssuer.snapshot
        snapshot.validationError?.let { raise(it) }
        val file = ensureNotNull(snapshot.file) {
            VerificationError.Crl("CRL for $requestedIssuer is unavailable after update")
        }
        validateCRL(cachedIssuer.name, file).bind()
        file
    }

    private fun needsUpdate(snapshot: Snapshot): Boolean {
        val file = snapshot.file ?: return true
        val now = clock.now()
        return file.nextUpdate?.toKotlinInstant()?.let { it < now.atMillisecondPrecision() } == true ||
            now - snapshot.updated >= crlMaximumAge
    }

    private suspend fun refresh(crl: CachedIssuer): Either<VerificationError, Snapshot> = either {
        val downloadedCrl = crlRetriever.updateCRL(crl.url).bind()
        validateCRL(crl.name, downloadedCrl).bind()
        Snapshot(downloadedCrl, clock.now())
    }.onLeft {
        log.warn("Failed to update CRL for ${crl.name}!")
    }

    private fun validateCRL(issuer: X500Name, crlFile: X509CRL): Either<VerificationError.Crl, Unit> = either {
        val issuerCertificate = ensureNotNull(
            trustedCertificates.firstOrNull { X500Name(it.subjectX500Principal.name) == issuer }
        ) {
            VerificationError.Crl("Could not find CA certificate for issuer $issuer in truststore. Cannot verify CRL signature")
        }
        validateCrlSignature(issuer, crlFile, issuerCertificate, provider).bind()
        validateValidityWindow(issuer, crlFile, clock.now()).bind()
    }
}

data class CRL(
    val x500Name: X500Name,
    val url: String,
    var file: X509CRL?,
    var updated: Instant = Clock.System.now(),
    var validationError: VerificationError.Crl? = null
)

private fun validateCrlSignature(
    expectedIssuer: X500Name,
    crlFile: X509CRL,
    issuerCertificate: X509Certificate,
    provider: Provider
): Either<VerificationError.Crl, Unit> = either {
    val issuer = Either.catch { crlFile.issuerX500Principal.name }
        .mapLeft { VerificationError.Crl("Could not read CRL issuer for $expectedIssuer", it) }
        .bind()
    ensure(expectedIssuer == X500Name(issuer)) {
        VerificationError.Crl("CRL file issued by $issuer, but expected $expectedIssuer! This should not happen!")
    }
    Either.catch { crlFile.verify(issuerCertificate.publicKey, provider.name) }
        .mapLeft {
            VerificationError.Crl(
                "Could not verify CRL signature for $expectedIssuer against CA certificate <${issuerCertificate.subjectX500Principal.name}>",
                it
            )
        }.bind()
}

private fun validateValidityWindow(issuer: X500Name, file: X509CRL, time: Instant): Either<VerificationError.Crl, Unit> = either {
    val now = time.atMillisecondPrecision()
    ensure(file.nextUpdate?.toKotlinInstant()?.let { it < now } != true) {
        VerificationError.Crl("CRL for $issuer has expired (nextUpdate <${file.nextUpdate}>)")
    }
    ensure(file.thisUpdate.toKotlinInstant() <= now) {
        VerificationError.Crl("CRL for $issuer is not yet valid (thisUpdate <${file.thisUpdate}>)")
    }
}
