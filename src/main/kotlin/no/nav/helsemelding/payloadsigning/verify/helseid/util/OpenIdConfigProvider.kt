package no.nav.helsemelding.payloadsigning.verify.helseid.util

import arrow.core.Either
import arrow.core.getOrElse
import com.nimbusds.oauth2.sdk.id.Issuer
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata
import io.github.oshai.kotlinlogging.KotlinLogging
import no.nav.helsemelding.payloadsigning.config
import java.net.URI
import java.net.URL
import java.time.Instant

private val log = KotlinLogging.logger {}

object OpenIdConfigProvider {
    private val nhnUrl: String = config().helseId.nhnUrl
    private val cacheTimeInSec = config().helseId.openIdConfigCacheTimeInSec
    private var cachedConfig: OIDCProviderMetadata? = null
    private var lastFetched: Instant? = null

    val issuer: String
        get() =
            Either.catch { this.getConfig().issuer.value }.getOrElse {
                val defaultIssuer = config().helseId.issuerDefaultValue
                log.warn { "Failed to get OpenID issuer from $nhnUrl, use default value $defaultIssuer" }
                defaultIssuer
            }

    val jwksUrl: URL
        get() =
            Either.catch { this.getConfig().jwkSetURI.toURL() }.getOrElse {
                val defaultJwksUrl = config().helseId.jwksUrlDefaultValue
                log.warn { "Failed to get OpenID JWK set URL from $nhnUrl, use default value $defaultJwksUrl" }
                URI.create(defaultJwksUrl).toURL()
            }

    private fun getConfig(): OIDCProviderMetadata {
        val now = Instant.now()
        if (cachedConfig != null &&
            lastFetched != null &&
            now.isBefore(lastFetched?.plusSeconds(cacheTimeInSec))
        ) {
            return cachedConfig!!
        }

        return loadOpenIdConfig()
    }

    private fun loadOpenIdConfig(): OIDCProviderMetadata {
        val issuer = Issuer(nhnUrl)
        val metadata = OIDCProviderMetadata.resolve(issuer)
        lastFetched = Instant.now()
        cachedConfig = metadata
        return metadata
    }
}
