package no.nav.helsemelding.payloadsigning.verify

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import io.ktor.server.routing.routing
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import io.micrometer.prometheus.PrometheusConfig
import io.micrometer.prometheus.PrometheusMeterRegistry
import no.nav.helsemelding.payloadsigning.plugin.internalRoutes
import java.net.SocketTimeoutException

class HelseIdStatusRouteSpec : StringSpec({
    "returns OK when JWKS is reachable" {
        statusApp {
            val response = client.get("/internal/status/helseid")

            response.status shouldBe HttpStatusCode.OK
            response.bodyAsText() shouldBe "HelseID JWKS is reachable"
        }
    }

    "returns service unavailable when JWKS cannot be reached" {
        statusApp({ throw SocketTimeoutException("Read timed out") }) {
            val response = client.get("/internal/status/helseid")

            response.status shouldBe HttpStatusCode.ServiceUnavailable
            response.bodyAsText() shouldBe "HelseID JWKS is unavailable"
        }
    }
}) {
    companion object {
        private fun statusApp(
            helseIdConnectionCheck: () -> Unit = {},
            testBlock: suspend ApplicationTestBuilder.() -> Unit
        ) = testApplication {
            application {
                routing {
                    internalRoutes(
                        PrometheusMeterRegistry(PrometheusConfig.DEFAULT),
                        helseIdConnectionCheck
                    )
                }
            }
            testBlock()
        }
    }
}
