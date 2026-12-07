package no.nav.helsemelding.payloadsigning

import arrow.fx.coroutines.ExitCase
import arrow.fx.coroutines.ResourceScope
import arrow.fx.coroutines.await.awaitAll
import io.github.oshai.kotlinlogging.KotlinLogging
import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.engine.cio.CIOEngineConfig
import io.ktor.client.plugins.HttpRequestRetry
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.contentnegotiation.ContentNegotiation
import io.ktor.serialization.kotlinx.json.json
import io.micrometer.prometheus.PrometheusConfig.DEFAULT
import io.micrometer.prometheus.PrometheusMeterRegistry
import kotlinx.serialization.json.Json
import no.nav.helsemelding.payloadsigning.config.HttpClientConfig

private val log = KotlinLogging.logger {}

data class Dependencies(
    val meterRegistry: PrometheusMeterRegistry,
    val verificationHttpClient: HttpClient
)

internal fun createVerificationHttpClient(): HttpClient = HttpClient(CIO) {
    expectSuccess = true
    install(HttpRequestRetry) {
        retryOnServerErrors(maxRetries = 1)
        exponentialDelay()
    }
    install(HttpTimeout) {
        connectTimeoutMillis = 5_000
        socketTimeoutMillis = 20_000
        requestTimeoutMillis = 30_000
    }
}

// TODO: Rename
internal fun httpTokenClient(config: HttpClientConfig): HttpClient =
    HttpClient(CIO) {
        engine { configureConnections(config) }
        install(ContentNegotiation) {
            json(Json { ignoreUnknownKeys = true })
        }
    }

private fun CIOEngineConfig.configureConnections(config: HttpClientConfig) {
    maxConnectionsCount = config.maxConnectionsCount
    requestTimeout = config.requestTimeout.inWholeMilliseconds
    endpoint.connectTimeout = config.connectionTimeout.inWholeMilliseconds
    endpoint.socketTimeout = config.socketTimeout.inWholeMilliseconds
}

internal suspend fun ResourceScope.httpClient(config: HttpClientConfig): HttpClient =
    install({ httpTokenClient(config) }) { c, _: ExitCase ->
        c.close().also { log.info { "Closed http client" } }
    }

internal suspend fun ResourceScope.metricsRegistry(): PrometheusMeterRegistry =
    install({ PrometheusMeterRegistry(DEFAULT) }) { p, _: ExitCase ->
        p.close().also { log.info { "Closed prometheus registry" } }
    }

suspend fun ResourceScope.dependencies(): Dependencies = awaitAll {
    val metricsRegistry = async { metricsRegistry() }
//    val httpClient = async { install({ createVerificationHttpClient() }) { client, _ -> client.close() } }
    val httpClient = async { httpClient(config().httpClient) }

    Dependencies(
        meterRegistry = metricsRegistry.await(),
        verificationHttpClient = httpClient.await()
    )
}
