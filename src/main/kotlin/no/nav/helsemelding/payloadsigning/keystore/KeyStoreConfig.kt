package no.nav.helsemelding.payloadsigning.keystore

import arrow.core.Either
import arrow.core.left
import arrow.core.recover
import arrow.core.right
import io.github.oshai.kotlinlogging.KotlinLogging
import no.nav.helsemelding.payloadsigning.configuration.getEnvVar
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileInputStream
import java.io.InputStream

private val log = KotlinLogging.logger {}

sealed interface KeyStoreError {
    data class ResourceNotFound(val path: String) : KeyStoreError
    data class FileNotFound(val path: String) : KeyStoreError
    data class FileOpenFailed(val path: String, val cause: Throwable) : KeyStoreError
}

data class KeyStoreConfig(
    val keyStoreFilePath: String,
    val keyStorePass: String,
    val keyStoreType: String
) {
    fun openKeyStoreInputStream(): Either<KeyStoreError, InputStream> =
        openFromFile(keyStoreFilePath)
            .recover { openFromClasspath(keyStoreFilePath).bind() }
            .also { result ->
                result.onLeft { error ->
                    log.error { "Failed to load keystore $keyStoreFilePath: $error" }
                }
            }

    private fun openFromFile(path: String): Either<KeyStoreError, InputStream> =
        File(path)
            .takeIf(File::exists)
            ?.also { log.info { "Getting store file from file <$path>" } }
            ?.let { file ->
                Either.catch { FileInputStream(file) }
                    .mapLeft { KeyStoreError.FileOpenFailed(path, it) }
            }
            ?: KeyStoreError.FileNotFound(path).left()

    private fun openFromClasspath(path: String): Either<KeyStoreError, InputStream> =
        run {
            log.info { "Getting store file from resources <$path>" }
            readResourceBytes(path).map { bytes -> ByteArrayInputStream(bytes) }
        }

    private fun readResourceBytes(path: String): Either<KeyStoreError, ByteArray> =
        this::class.java.classLoader
            .getResourceAsStream(path)
            ?.use { it.readBytes() }
            ?.right()
            ?: KeyStoreError.ResourceNotFound(path).left()
}

// TODO: Unsure whether this is needed, replace with proper config?
internal fun trustStoreConfig() = KeyStoreConfig(
    keyStoreFilePath = getEnvVar("TRUSTSTORE_PATH", resolveDefaultTruststorePath()),
    keyStorePass = getEnvVar("TRUSTSTORE_PWD", "123456789"),
    keyStoreType = "PKCS12"
)

private fun resolveDefaultTruststorePath(): String? {
    return when (getEnvVar("NAIS_CLUSTER_NAME", "lokaltest")) {
        "dev-fss", "prod-fss" -> null
        else -> "truststore.p12" // Basically local testing
    }
}
