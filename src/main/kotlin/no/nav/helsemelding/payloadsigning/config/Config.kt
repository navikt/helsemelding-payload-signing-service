package no.nav.helsemelding.payloadsigning.config

import no.nav.helsemelding.payloadsigning.keystore.KeyStoreConfig
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.CertificateAuthority
import kotlin.time.Duration

internal val oidSyntax = Regex("""(?:[01]\.(?:[0-9]|[1-3][0-9])|2\.(?:0|[1-9][0-9]*))(?:\.(?:0|[1-9][0-9]*))*""")

data class Config(
    val server: Server,
    val keyStore: List<KeyStoreConfig>,
    val signing: Signing,
    val azureAuth: AzureAuth,
    val trustStore: KeyStoreConfig,
    val seid2OrganizationIdentifierOid: String,
    val organizationNumberDnSearchOrder: List<String>,
    val businessCertificatePolicyOids: List<String>,
    val certificateAuthorities: List<CertificateAuthority>,
    val helseId: HelseId,
    val httpClient: HttpClientConfig
) {
    init {
        require(seid2OrganizationIdentifierOid.startsWith("OID.") && oidSyntax.matches(seid2OrganizationIdentifierOid.removePrefix("OID."))) {
            "seid2OrganizationIdentifierOid must be an RFC 1779 attribute OID (for example, OID.2.5.4.97)"
        }
        require(organizationNumberDnSearchOrder.isNotEmpty() && organizationNumberDnSearchOrder.none { it.isBlank() }) {
            "organizationNumberDnSearchOrder must contain at least one attribute and no blank entries"
        }
    }
}

data class Server(
    val port: Port,
    val preWait: Duration
)

@JvmInline
value class Port(val value: Int)

data class Signing(
    val certificateAlias: String
)

data class AzureAuth(
    val issuer: Issuer,
    val appName: AppName,
    val appScope: AppScope,
    val clusterName: ClusterName,
    val azureWellKnownUrl: AzureWellKnownUrl,
    val acceptedAudience: AcceptedAudience
) {
    @JvmInline
    value class Issuer(val value: String)

    @JvmInline
    value class AppName(val value: String)

    @JvmInline
    value class ClusterName(val value: String)

    @JvmInline
    value class AppScope(val value: String)

    @JvmInline
    value class AzureWellKnownUrl(val value: String)

    @JvmInline
    value class AcceptedAudience(val value: String)
}

data class HttpClientConfig(
    val maxConnectionsCount: Int,
    val connectionTimeout: Duration,
    val requestTimeout: Duration,
    val socketTimeout: Duration
)

data class HelseId(
    val nhnUrl: String,
    val openIdConfigCacheTimeInSec: Long,
    val issuerDefaultValue: String,
    val jwksUrlDefaultValue: String,
    val allowedClockSkewInMs: Long,
    val allowedMessageGenerationGapInMs: Long
)
