package no.nav.helsemelding.payloadsigning.verify.validation.certificate

import arrow.core.Either
import arrow.core.raise.either
import arrow.core.raise.ensure
import arrow.core.raise.ensureNotNull
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import no.nav.helsemelding.payloadsigning.keystore.KeyStoreManager
import no.nav.helsemelding.payloadsigning.keystore.trustStoreConfig
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.slf4j.LoggerFactory
import java.math.BigInteger
import java.security.Provider
import java.security.cert.CRLReason
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Date
import java.util.concurrent.ConcurrentHashMap

class CRLChecker(
    private val crlRetriever: CRLRetriever,
    trustStore: KeyStoreManager = KeyStoreManager(trustStoreConfig()),
    private val provider: Provider = BouncyCastleProvider()
) {
    private val log = LoggerFactory.getLogger(CRLChecker::class.java)
    private val crlMaximumAgeInSeconds: Long = 3600L
    private val trustedCertificates: Set<X509Certificate> =
        trustStore.getTrustedRootCerts() + trustStore.getIntermediateCerts()

    // A per-issuer mutex prevents a thundering herd: when a CRL is stale or missing,
    // concurrent requests don't all fetch it from the issuer at once.
    private val updateLocks = ConcurrentHashMap<X500Name, Mutex>()

    @Volatile
    private var crlList: List<CRL>? = null
    private val initLock = Mutex()

    private suspend fun getCrlList(): List<CRL> {
        crlList?.let { return it }
        return initLock.withLock {
            crlList ?: crlRetriever.updateAllCRLs().onEach { crl ->
                crl.file?.let { file ->
                    crl.validationError = validateCRL(crl, file).fold(
                        ifLeft = {
                            log.warn("CRL validation for ${crl.x500Name} failed at startup!")
                            it
                        },
                        ifRight = { null }
                    )
                }
            }.also { crlList = it }
        }
    }

    suspend fun getCRLRevocationInfo(issuer: String, serialNumber: BigInteger): Either<VerificationError, Unit> = either {
        val issuerName = Either.catch { X500Name(issuer) }
            .mapLeft { VerificationError.Unexpected(it.message ?: "Invalid certificate issuer", it) }
            .bind()
        val file = getCRLFile(issuerName).bind()
        val revoked = Either.catch { file.getRevokedCertificate(serialNumber) }
            .mapLeft { VerificationError.Crl("Could not read CRL for $issuerName", it) }
            .bind()
        if (revoked != null) {
            val message = "Certificate revoked: serial number <$serialNumber> revoked with reason <${revoked.revocationReason}> at <${revoked.revocationDate}>"
            when (revoked.revocationReason) {
                CRLReason.CERTIFICATE_HOLD -> raise(VerificationError.Crl(message))
                else -> raise(VerificationError.Certificate(message))
            }
        }
    }

    private suspend fun getCRLFile(issuer: X500Name): Either<VerificationError, X509CRL> = either {
        val entries = Either.catch { getCrlList() }
            .mapLeft { VerificationError.Unexpected(it.message ?: "Could not initialize CRLs", it) }
            .bind()
        val crl = ensureNotNull(entries.firstOrNull { it.x500Name == issuer }) {
            VerificationError.Crl("Issuer $issuer is not supported. Add the issuer to the CRL list to support it")
        }
        val lock = updateLocks.computeIfAbsent(issuer) { Mutex() }
        lock.withLock {
            if (needsUpdate(crl)) {
                updateCRL(crl)
            }
            crl.validationError?.let { raise(it) }
            val file = ensureNotNull(crl.file) {
                VerificationError.Crl("CRL for $issuer is unavailable after update")
            }
            validateCRL(crl, file).bind()
            file
        }
    }

    private fun needsUpdate(crl: CRL): Boolean =
        crl.file == null ||
            crl.file?.nextUpdate?.before(Date.from(Instant.now())) == true ||
            !crl.updated.isAfter(Instant.now().minusSeconds(crlMaximumAgeInSeconds))

    private suspend fun updateCRL(crl: CRL) {
        either {
            val downloadedCrl = crlRetriever.updateCRL(crl.url).bind()
            validateCRL(crl, downloadedCrl).bind()
            crl.file = downloadedCrl
            crl.updated = Instant.now()
            crl.validationError = null
        }.onLeft {
            log.warn("Failed to update CRL for ${crl.x500Name}!")
        }
    }

    private fun validateCRL(crl: CRL, crlFile: X509CRL): Either<VerificationError.Crl, Unit> = either {
        val issuerCertificate = ensureNotNull(
            trustedCertificates.firstOrNull { X500Name(it.subjectX500Principal.name) == crl.x500Name }
        ) {
            VerificationError.Crl("Could not find CA certificate for issuer ${crl.x500Name} in truststore. Cannot verify CRL signature")
        }
        crl.validate(crlFile, issuerCertificate, provider).bind()
        crl.validateValidityWindow(crlFile).bind()
    }
}

data class CRL(
    val x500Name: X500Name,
    val url: String,
    var file: X509CRL?,
    var updated: Instant = Instant.now(),
    var validationError: VerificationError.Crl? = null
) {
    fun validate(crlFile: X509CRL, issuerCertificate: X509Certificate, provider: Provider): Either<VerificationError.Crl, Unit> = either {
        val issuer = Either.catch { crlFile.issuerX500Principal.name }
            .mapLeft { VerificationError.Crl("Could not read CRL issuer for $x500Name", it) }
            .bind()
        ensure(x500Name == X500Name(issuer)) {
            VerificationError.Crl("CRL file issued by $issuer, but expected $x500Name! This should not happen!")
        }
        Either.catch { crlFile.verify(issuerCertificate.publicKey, provider.name) }
            .mapLeft {
                VerificationError.Crl(
                    "Could not verify CRL signature for $x500Name against CA certificate <${issuerCertificate.subjectX500Principal.name}>",
                    it
                )
            }.bind()
    }

    internal fun validateValidityWindow(crlFile: X509CRL): Either<VerificationError.Crl, Unit> = either {
        val now = Date.from(Instant.now())
        ensure(crlFile.nextUpdate?.before(now) != true) {
            VerificationError.Crl("CRL for $x500Name has expired (nextUpdate <${crlFile.nextUpdate}>)")
        }
        ensure(!crlFile.thisUpdate.after(now)) {
            VerificationError.Crl("CRL for $x500Name is not yet valid (thisUpdate <${crlFile.thisUpdate}>)")
        }
    }
}
