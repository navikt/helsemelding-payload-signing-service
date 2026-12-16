package no.nav.helsemelding.payloadsigning.verify.validation.certificate

import arrow.core.Either
import io.kotest.assertions.arrow.core.shouldBeLeft
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.collections.shouldContainExactlyInAnyOrder
import io.kotest.matchers.collections.shouldNotBeEmpty
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.ktor.client.HttpClient
import io.ktor.client.plugins.HttpSend
import io.ktor.client.plugins.plugin
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.server.testing.testApplication
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.mockk
import io.mockk.spyk
import kotlinx.coroutines.CancellationException
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import org.bouncycastle.asn1.x500.X500Name
import java.security.cert.CRLException
import java.security.cert.X509CRL

class CRLRetrieverSpec : StringSpec({

    val testCertificateAuthoritiesWithCrl = listOf(
        CertificateAuthority(
            dn = "CN=Buypass Class 3 Test4 CA G2 ST Business, O=Buypass AS, OID.2.5.4.97=NTRNO-983163327, C=NO",
            issuer = "BUYPASS",
            ocspUrl = "http://ocspbs.test4.buypassca.com",
            crlUrl = "http://crl.test4.buypassca.com/BPCl3CaG2STBS.crl"
        ),
        CertificateAuthority(
            dn = "CN=Buypass Class 3 Test4 CA G2 HT Person, O=Buypass AS, OID.2.5.4.97=NTRNO-983163327, C=NO",
            issuer = "BUYPASS",
            ocspUrl = "https://pno.test4.buypassca.com",
            crlUrl = "http://crl.test4.buypassca.com/BPCl3CaG2HTPS.crl"
        ),
        CertificateAuthority(
            dn = "CN=Buypass Class 3 Test4 CA G2 HT Business, O=Buypass AS, OID.2.5.4.97=NTRNO-983163327, C=NO",
            issuer = "BUYPASS",
            ocspUrl = "http://ocspbs.test4.buypassca.com",
            crlUrl = "http://crl.test4.buypassca.com/BPCl3CaG2HTBS.crl"
        ),
        CertificateAuthority(
            dn = "CN=Commfides Legal Person - G3 - TEST, OID.2.5.4.97=NTRNO-988312495, O=Commfides Norge AS, C=NO",
            issuer = "COMMFIDES",
            ocspUrl = "https://ocsp1.test.commfides.com/ocsp",
            crlUrl = "https://crl.test.commfides.com/G3/CommfidesLegalPersonCA-G3-TEST.crl"
        ),
        CertificateAuthority(
            dn = "CN=Commfides Natural Person - G3 - TEST, OID.2.5.4.97=NTRNO-988312495, O=Commfides Norge AS, C=NO",
            issuer = "COMMFIDES",
            ocspUrl = "https://ocsp1.test.commfides.com/ocsp",
            crlUrl = "https://crl.test.commfides.com/G3/CommfidesNaturalPersonCA-G3-TEST.crl"
        )
    )

    "Updating all CRLs returns one entry per configured issuer" {
        val crlUrlsByIssuer = testCertificateAuthoritiesWithCrl.associate { it.dn to it.crlUrl!! }
        val expectedIssuers = crlUrlsByIssuer.keys.map { X500Name(it) }
        expectedIssuers.shouldNotBeEmpty()

        val crls = HttpClient().use { CRLRetriever(it, crlUrlsByIssuer).updateAllCRLs() }

        crls.map { it.x500Name } shouldContainExactlyInAnyOrder expectedIssuers
    }

    "each issuer retains its own download outcome" {
        val retriever = spyk(CRLRetriever(mockk(), linkedMapOf("CN=Bad" to "bad", "CN=Good" to "good")))
        val healthy = mockk<X509CRL>()
        coEvery { retriever.updateCRL("bad") } returns Either.Left(VerificationError.Crl("download failed"))
        coEvery { retriever.updateCRL("good") } returns Either.Right(healthy)

        val result = retriever.updateAllCRLs()

        result.map { it.url } shouldBe listOf("bad", "good")
        result.map { it.file } shouldBe listOf(null, healthy)
    }

    "issuer download cancellation escapes instead of producing an unavailable entry" {
        val retriever = spyk(CRLRetriever(mockk(), mapOf("CN=Issuer" to "url")))
        coEvery { retriever.updateCRL("url") } throws CancellationException("cancelled")

        shouldThrow<CancellationException> { retriever.updateAllCRLs() }
    }

    "an invalid issuer DN fails before looking up its URL" {
        val retriever = spyk(CRLRetriever(mockk(), mapOf("not a DN" to "url")))

        shouldThrow<IllegalArgumentException> { retriever.updateAllCRLs() }

        coVerify(exactly = 0) { retriever.updateCRL(any()) }
    }

    "malformed downloaded bytes return a CRL error at decoding" {
        testApplication {
            application {
                routing {
                    get("/crl") { call.respondText("not a CRL") }
                }
            }
            val result = CRLRetriever(client, emptyMap()).updateCRL("/crl")

            val failure = result.shouldBeLeft().shouldBeInstanceOf<VerificationError.Crl>()
            failure.description shouldBe "Could not update CRL from /crl"
            failure.cause.shouldBeInstanceOf<CRLException>()
        }
    }

    "cancellation in the HTTP operation escapes the download capture" {
        testApplication {
            client.plugin(HttpSend).intercept { throw CancellationException("cancelled") }

            shouldThrow<CancellationException> {
                CRLRetriever(client, emptyMap()).updateCRL("/crl")
            }
        }
    }
})
