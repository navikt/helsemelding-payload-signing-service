package no.nav.helsemelding.payloadsigning.verify.helseid.util

import arrow.core.Either
import arrow.core.getOrElse
import com.nimbusds.oauth2.sdk.id.Issuer
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata
import io.github.oshai.kotlinlogging.KotlinLogging
import no.nav.helsemelding.payloadsigning.config
import no.nav.helsemelding.payloadsigning.config.HelseId
import java.net.URI
import java.net.URL
import java.time.Clock
import java.time.Instant
import kotlin.time.toJavaDuration

private val log = KotlinLogging.logger {}

object OpenIdConfigProvider {
    private val discovery = OpenIdDiscovery(config().helseId, Clock.systemUTC()) { OIDCProviderMetadata.resolve(it) }

    val issuer: String get() = discovery.issuer
    val jwksUrl: URL get() = discovery.jwksUrl
}

internal class OpenIdDiscovery(
    private val settings: HelseId,
    private val clock: Clock,
    private val loadMetadata: (Issuer) -> OIDCProviderMetadata
) {
    private data class CacheEntry(val metadata: OIDCProviderMetadata, val fetchedAt: Instant)

    private var cached: CacheEntry? = null

    val issuer: String
        get() =
            Either.catch { getConfig().issuer.value }.getOrElse {
                val defaultIssuer = settings.issuerDefaultValue.value
                log.warn { "Failed to get OpenID issuer from ${settings.nhnUrl.value}, use default value $defaultIssuer" }
                defaultIssuer
            }

    val jwksUrl: URL
        get() =
            Either.catch { getConfig().jwkSetURI.toURL() }.getOrElse {
                val defaultJwksUrl = settings.jwksUrlDefaultValue.value
                log.warn { "Failed to get OpenID JWK set URL from ${settings.nhnUrl.value}, use default value $defaultJwksUrl" }
                URI.create(defaultJwksUrl).toURL()
            }

    private fun getConfig(): OIDCProviderMetadata {
        val now = clock.instant()
        cached?.let { entry ->
            if (now.isBefore(entry.fetchedAt.plus(settings.openIdConfigCacheTime.toJavaDuration()))) return entry.metadata
        }

        val metadata = loadMetadata(Issuer(settings.nhnUrl.value))
        cached = CacheEntry(metadata, clock.instant())
        return metadata
    }
}
