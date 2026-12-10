package no.nav.helsemelding.payloadsigning.keystore

import arrow.core.Either
import arrow.core.flatMap
import arrow.core.getOrElse
import arrow.core.raise.either
import io.github.oshai.kotlinlogging.KotlinLogging
import no.nav.helsemelding.payloadsigning.verify.util.isSelfIssued
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.math.BigInteger
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Security
import java.security.cert.X509Certificate
import java.util.Collections.enumeration
import java.util.Enumeration
import javax.security.auth.x500.X500Principal

private val log = KotlinLogging.logger {}

sealed interface KeyStoreResolverError {
    data class Input(val config: KeyStoreConfig, val error: KeyStoreError) : KeyStoreResolverError
    data class LoadFailed(val config: KeyStoreConfig, val cause: Throwable) : KeyStoreResolverError
}

class KeyStoreManager(private vararg val keyStoreConfig: KeyStoreConfig) {
    private val keyStores: List<Pair<KeyStore, KeyStoreConfig>>

    init {
        Security.addProvider(BouncyCastleProvider())
        keyStores = keyStoreResolver()
    }

    fun getPrivateKey(serialNumber: BigInteger): PrivateKey? =
        keyStores.asSequence()
            .mapNotNull { (store, config) ->
                store.aliases()
                    .asSequence()
                    .firstOrNull { alias ->
                        (store.getCertificate(alias) as? X509Certificate)
                            ?.serialNumber == serialNumber
                    }
                    ?.let { alias ->
                        store.getKey(alias, config.keyStorePass.toCharArray()) as? PrivateKey
                    }
            }
            .firstOrNull()

    fun getCertificate(alias: String): X509Certificate =
        keyStores
            .firstNotNullOf { (store) -> store.getCertificate(alias) as X509Certificate }

    private fun keyStoreResolver(): List<Pair<KeyStore, KeyStoreConfig>> =
        either {
            keyStoreConfig.map { config -> loadKeyStore(config).bind() to config }
        }
            .getOrElse { e -> error("Keystore initialization failed: $e") }

    private fun loadKeyStore(config: KeyStoreConfig): Either<KeyStoreResolverError, KeyStore> =
        config.openKeyStoreInputStream()
            .mapLeft { KeyStoreResolverError.Input(config, it) }
            .flatMap { input ->
                val keyStore = KeyStore.getInstance(config.keyStoreType)
                Either.catch {
                    input.use { keyStore.load(it, config.keyStorePass.toCharArray()) }
                    log.debug { "Keystore loaded successfully: ${config.keyStoreFilePath}" }
                    keyStore
                }
                    .mapLeft { t -> KeyStoreResolverError.LoadFailed(config, t) }
            }
            .onLeft { err ->
                log.error { "Failed to load keystore: ${config.keyStoreFilePath}. Reason: $err" }
            }

    internal fun getKey(alias: String) =
        keyStores.first { (store) -> store.isKeyEntry(alias) }
            .let { (store, config) -> store.getKey(alias, config.keyStorePass.toCharArray()) } as PrivateKey

    private fun getPublicCertificates(): Map<String, X509Certificate> {
        val certificates: MutableMap<String, X509Certificate> = HashMap()
        aliases().iterator().forEach { alias ->
            if (hasCertEntry(alias)) {
                certificates[getCertificate(alias).serialNumber.toString()] = getCertificate(alias)
            }
        }
        return certificates
    }

    private fun hasCertEntry(alias: String): Boolean {
        return keyStores.any { (store) ->
            store.isCertificateEntry(alias) && store.getCertificate(alias) is X509Certificate
        }
    }

    fun getTrustedRootCerts(): Set<X509Certificate> {
        return getPublicCertificates().values.filter { isSelfIssued(it) }.toSet().onEach {
            log.info { "Loaded root certificate: <${it.serialNumber.toString(16)}> <${it.subjectX500Principal.name}> <${it.issuerX500Principal}>" }
        }
    }

    fun getIntermediateCerts(): Set<X509Certificate> {
        return getPublicCertificates().values.filterNot { isSelfIssued(it) }.toSet().onEach {
            log.info { "Loaded intermediate certificate: <${it.serialNumber.toString(16)}> <${it.subjectX500Principal.name}> <${it.issuerX500Principal}>" }
        }
    }

    // FIXME: Change to use Either.catch
    fun getCertificateChain(alias: String): Array<X509CertificateHolder> {
        return keyStores
            .firstNotNullOfOrNull { (store) -> store.getCertificateChain(alias) }
            ?.filterIsInstance<X509Certificate>()?.map { JcaX509CertificateHolder(it) }?.toTypedArray()
            ?: emptyArray()
    }

    fun getKeyForIssuer(issuer: X500Principal): Pair<PrivateKey, X509Certificate> {
        log.debug { "Checking key for ${issuer.name} " }
        return getPrivateCertificates().filter { (alias, privCert) ->
            // FIXME: Look into if this can be moved to its own function
            issuer.name.split(", ", ",") // "getRdns", a workaround because no built-in functionality was found
                .filter { rdn ->
                    !listOf("C=", "L=", "ST=")
                        .any { rdnToIgnore -> rdn.contains(rdnToIgnore, false) }
                }
                .any { rdn ->
                    privCert.issuerX500Principal.name.contains(rdn) // "Loose" matching for key. RDN match for CN not needed
                }
        }.map {
            log.debug { "Serial number found: ${it.key} for issuer $issuer" }
            Pair(getPrivateKey(it.key.toBigInteger())!!, it.value)
        }.first()
    }

    private fun getPrivateCertificates(): Map<String, X509Certificate> {
        val certificates: MutableMap<String, X509Certificate> = HashMap()
        keyStores.forEach { (store) ->
            store.aliases().asSequence().forEach { alias ->
                if (hasPrivateKeyEntry(alias)) {
                    certificates[(store.getCertificate(alias) as X509Certificate).serialNumber.toString()] =
                        store.getCertificate(alias) as X509Certificate
                }
            }
        }
        return certificates
    }

    private fun hasPrivateKeyEntry(alias: String): Boolean {
        return keyStores.any { (store, config) ->
            store.isKeyEntry(alias) && store.getKey(alias, config.keyStorePass.toCharArray()) is PrivateKey
        }
    }

    fun getCertificateAlias(certificate: X509Certificate) =
        keyStores.firstNotNullOf { (store) -> store.getCertificateAlias(certificate) }

    internal fun aliasSequence(): Sequence<String> =
        keyStores.asSequence().flatMap { (store, _) -> store.aliases().asSequence() }

    fun aliases(): Enumeration<String> =
        enumeration(keyStores.flatMap { (store, _) -> store.aliases().toList() })
}
