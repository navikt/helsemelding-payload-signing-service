package no.nav.helsemelding.payloadsigning.verify.helseid.testutils

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import java.security.KeyStore
import java.security.cert.X509Certificate

class X509UtilsSpec : StringSpec({
    "fixture thumbprints retain their lowercase padded hex encoding" {
        val store = KeyStore.getInstance("PKCS12")
        val fixture = checkNotNull(X509Utils::class.java.getResourceAsStream("/keystore/test_keystore2026.p12"))
        fixture.use { store.load(it, "123456789".toCharArray()) }
        val certificate = store.getCertificate("nav_virksomhet") as X509Certificate

        X509Utils.thumbprintHex(certificate, "SHA-1") shouldBe "4fd837c8463752179a6f1eb25f017d004e225152"
        X509Utils.thumbprintHex(certificate) shouldBe "e084733833e183633fd627e8e53e40a793156c18838df0d27924be1237e208d5"
    }
})
