package no.nav.helsemelding.payloadsigning.verify.helseid.util

import com.nimbusds.oauth2.sdk.id.Issuer
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import no.nav.helsemelding.payloadsigning.config
import java.io.IOException
import java.net.URI
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.concurrent.CancellationException
import kotlin.time.Duration.Companion.milliseconds

class OpenIdConfigProviderSpec : StringSpec({
    val settings = config().helseId
    val start = Instant.parse("2026-01-01T00:00:00Z")
    val fixedClock = Clock.fixed(start, ZoneOffset.UTC)

    "successful metadata is cached for both properties" {
        val metadata = mockk<OIDCProviderMetadata>()
        every { metadata.issuer } returns Issuer("https://issuer.example.test")
        every { metadata.jwkSetURI } returns URI.create("https://issuer.example.test/jwks")
        val loader = mockk<(Issuer) -> OIDCProviderMetadata>()
        every { loader(any()) } returns metadata
        val discovery = OpenIdDiscovery(settings, fixedClock, loader)

        discovery.issuer shouldBe "https://issuer.example.test"
        discovery.jwksUrl shouldBe URI.create("https://issuer.example.test/jwks").toURL()
        discovery.issuer shouldBe "https://issuer.example.test"

        verify(exactly = 1) { loader(any()) }
    }

    "failed metadata uses property defaults and is not cached" {
        val loader = mockk<(Issuer) -> OIDCProviderMetadata>()
        every { loader(any()) } throws IOException("metadata unavailable")
        val discovery = OpenIdDiscovery(settings, fixedClock, loader)

        discovery.issuer shouldBe settings.issuerDefaultValue.value
        discovery.jwksUrl shouldBe URI.create(settings.jwksUrlDefaultValue.value).toURL()

        verify(exactly = 2) { loader(any()) }
    }

    "invalid JWKS URL falls back without replacing the metadata issuer" {
        val metadata = mockk<OIDCProviderMetadata>()
        every { metadata.issuer } returns Issuer("https://issuer.example.test")
        every { metadata.jwkSetURI } returns URI.create("urn:invalid-jwks-url")
        val loader = mockk<(Issuer) -> OIDCProviderMetadata>()
        every { loader(any()) } returns metadata
        val discovery = OpenIdDiscovery(settings, fixedClock, loader)

        discovery.jwksUrl shouldBe URI.create(settings.jwksUrlDefaultValue.value).toURL()
        discovery.issuer shouldBe "https://issuer.example.test"

        verify(exactly = 1) { loader(any()) }
    }

    "issuer lookup cancellation is not recovered to a default" {
        val cancellation = CancellationException("cancelled")
        val discovery = OpenIdDiscovery(settings, fixedClock) { throw cancellation }

        shouldThrow<CancellationException> { discovery.issuer } shouldBe cancellation
    }

    "JWKS lookup cancellation is not recovered to a default" {
        val cancellation = CancellationException("cancelled")
        val discovery = OpenIdDiscovery(settings, fixedClock) { throw cancellation }

        shouldThrow<CancellationException> { discovery.jwksUrl } shouldBe cancellation
    }

    "metadata expires at the exact age limit measured from load completion" {
        var now = start
        val clock = mockk<Clock>()
        every { clock.instant() } answers { now }
        val discovery = OpenIdDiscovery(settings.copy(openIdConfigCacheTime = 10_500.milliseconds), clock) {
            val issuer = Issuer("https://issuer.example.test/${now.epochSecond}")
            now = now.plusSeconds(2)
            mockk<OIDCProviderMetadata> { every { this@mockk.issuer } returns issuer }
        }

        val firstIssuer = discovery.issuer
        val expiresAt = start.plusMillis(12_500)
        now = expiresAt.minusNanos(1)
        discovery.issuer shouldBe firstIssuer
        now = expiresAt
        discovery.issuer shouldBe "https://issuer.example.test/${expiresAt.epochSecond}"
    }
})
