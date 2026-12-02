package no.nav.helsemelding.payloadsigning.verify.helseid.util

import com.nimbusds.oauth2.sdk.id.Issuer
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.unmockkStatic
import io.mockk.verify
import no.nav.helsemelding.payloadsigning.config
import java.io.IOException
import java.net.URI
import java.util.concurrent.CancellationException

class OpenIdConfigProviderSpec : StringSpec({
    fun clearCache() {
        listOf("cachedConfig", "lastFetched").forEach { name ->
            OpenIdConfigProvider::class.java.getDeclaredField(name).apply {
                isAccessible = true
                set(null, null)
            }
        }
    }

    beforeEach {
        clearCache()
        mockkStatic(OIDCProviderMetadata::class)
    }

    afterEach {
        unmockkStatic(OIDCProviderMetadata::class)
        clearCache()
    }

    "successful metadata is cached for both properties" {
        val metadata = mockk<OIDCProviderMetadata>()
        every { metadata.issuer } returns Issuer("https://issuer.example.test")
        every { metadata.jwkSetURI } returns URI.create("https://issuer.example.test/jwks")
        every { OIDCProviderMetadata.resolve(any<Issuer>()) } returns metadata

        OpenIdConfigProvider.issuer shouldBe "https://issuer.example.test"
        OpenIdConfigProvider.jwksUrl shouldBe URI.create("https://issuer.example.test/jwks").toURL()
        OpenIdConfigProvider.issuer shouldBe "https://issuer.example.test"

        verify(exactly = 1) { OIDCProviderMetadata.resolve(any<Issuer>()) }
    }

    "failed metadata uses property defaults and is not cached" {
        every { OIDCProviderMetadata.resolve(any<Issuer>()) } throws IOException("metadata unavailable")

        OpenIdConfigProvider.issuer shouldBe config().helseId.issuerDefaultValue
        OpenIdConfigProvider.jwksUrl shouldBe URI.create(config().helseId.jwksUrlDefaultValue).toURL()

        verify(exactly = 2) { OIDCProviderMetadata.resolve(any<Issuer>()) }
    }

    "invalid JWKS URL falls back without replacing the metadata issuer" {
        val metadata = mockk<OIDCProviderMetadata>()
        every { metadata.issuer } returns Issuer("https://issuer.example.test")
        every { metadata.jwkSetURI } returns URI.create("urn:invalid-jwks-url")
        every { OIDCProviderMetadata.resolve(any<Issuer>()) } returns metadata

        OpenIdConfigProvider.jwksUrl shouldBe URI.create(config().helseId.jwksUrlDefaultValue).toURL()
        OpenIdConfigProvider.issuer shouldBe "https://issuer.example.test"

        verify(exactly = 1) { OIDCProviderMetadata.resolve(any<Issuer>()) }
    }

    "issuer lookup cancellation is not recovered to a default" {
        val cancellation = CancellationException("cancelled")
        every { OIDCProviderMetadata.resolve(any<Issuer>()) } throws cancellation

        shouldThrow<CancellationException> { OpenIdConfigProvider.issuer } shouldBe cancellation
    }

    "JWKS lookup cancellation is not recovered to a default" {
        val cancellation = CancellationException("cancelled")
        every { OIDCProviderMetadata.resolve(any<Issuer>()) } throws cancellation

        shouldThrow<CancellationException> { OpenIdConfigProvider.jwksUrl } shouldBe cancellation
    }
})
