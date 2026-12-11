package no.nav.helsemelding.payloadsigning.config

import no.nav.helsemelding.payloadsigning.keystore.KeyStoreConfig
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.CertificateAuthority
import kotlin.time.Duration

data class Config(
    val server: Server,
    val keyStoreConfigs: List<KeyStoreConfig>,
    val signing: Signing,
    val azureAuth: AzureAuth,
    val trustStore: KeyStoreConfig,
    val certificateMetadata: CertificateMetadataConfig,
    val certificateAuthorities: List<CertificateAuthority>,
    val helseId: HelseId,
    val httpClient: HttpClientConfig
)

data class CertificateMetadataConfig(
    val seid2OrganizationIdentifierOid: String,
    val organizationNumberDnSearchOrder: List<String>,
    val businessCertificatePolicyOids: List<String>
)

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
    val nhnUrl: NhnUrl,
    val openIdConfigCacheTime: Duration,
    val issuerDefaultValue: IssuerDefaultValue,
    val jwksUrlDefaultValue: JwksUrlDefaultValue,
    val allowedClockSkewInMs: Duration,
    val allowedMessageGenerationGapInMs: Duration
) {
    @JvmInline
    value class NhnUrl(val value: String)

    @JvmInline
    value class IssuerDefaultValue(val value: String)

    @JvmInline
    value class JwksUrlDefaultValue(val value: String)
}
