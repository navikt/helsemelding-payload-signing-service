package no.nav.helsemelding.payloadsigning.keystore

import io.kotest.core.spec.style.StringSpec
import io.kotest.engine.spec.tempfile
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import no.nav.helsemelding.payloadsigning.config
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.testutils.CRLTestFactory
import no.nav.helsemelding.payloadsigning.verify.validation.certificate.testutils.TestUtil.Companion.createInMemoryKeyStoreConfigMock
import org.bouncycastle.asn1.x500.X500Name
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64

private const val VALID_CERTIFICATE = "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"
private const val CERTIFICATE_ALIAS = "nav_virksomhet"

class KeyStoreManagerTest : StringSpec({

    "truststore partitions same-DN roots and different-DN intermediates" {
        val issuer = X500Name("CN=Test Root")
        val keys = CRLTestFactory.generateKeyPair()
        val root = CRLTestFactory.generateSelfSignedCaCertificate(issuer, keys)
        val intermediate = CRLTestFactory.generateLeafCertificate(issuer, X500Name("CN=Test Intermediate"), BigInteger.ONE, keys)
        val trustStore = KeyStoreManager(createInMemoryKeyStoreConfigMock(mapOf("root" to root, "intermediate" to intermediate)))

        trustStore.getTrustedRootCerts() shouldBe setOf(root)
        trustStore.getIntermediateCerts() shouldBe setOf(intermediate)
    }

    "aliases preserve configured store order and do not discard duplicate names" {
        val certificate = parseCertificate(VALID_CERTIFICATE)
        fun testStore(vararg aliases: String): Pair<KeyStore, KeyStoreConfig> {
            val file = tempfile()
            val store = KeyStore.getInstance("JKS").apply {
                load(null, null)
                aliases.forEach { setCertificateEntry(it, certificate) }
            }
            file.outputStream().use { store.store(it, charArrayOf()) }
            val savedStore = KeyStore.getInstance("JKS").apply {
                file.inputStream().use { load(it, charArrayOf()) }
            }
            return savedStore to KeyStoreConfig(file.absolutePath, "", "JKS")
        }

        val (firstStore, firstConfig) = testStore("zulu", "shared")
        val (secondStore, secondConfig) = testStore("alpha", "shared")
        val manager = KeyStoreManager(firstConfig, secondConfig)
        val emptyManager = KeyStoreManager()
        val expected = firstStore.aliases().toList() + secondStore.aliases().toList()
        val aliases = manager.aliasSequence()

        repeat(2) { aliases.toList() shouldBe expected }
        emptyManager.aliasSequence().toList() shouldBe emptyList()
        repeat(2) { manager.aliases().toList() shouldBe expected }
        emptyManager.aliases().toList() shouldBe emptyList()
    }

    "getCertificate should return a certificate from the keystore" {
        val keyStoreManager = KeyStoreManager(*config().keyStoreConfigs.toTypedArray())

        val certificate = keyStoreManager.getCertificate(CERTIFICATE_ALIAS)
        val encodedCertificate = Base64.getEncoder().encodeToString(certificate.encoded)

        encodedCertificate shouldBe VALID_CERTIFICATE
    }

    "getPrivateKey should return a matching private key from the keystore" {
        val keyStoreManager = KeyStoreManager(*config().keyStoreConfigs.toTypedArray())
        val validCertificate = parseCertificate(VALID_CERTIFICATE)

        val privateKey = keyStoreManager.getPrivateKey(validCertificate.serialNumber)

        val nonNullPrivateKey = privateKey.shouldNotBeNull()
        keysMatch(nonNullPrivateKey, validCertificate.publicKey) shouldBe true
    }
}) {
    companion object {
        fun parseCertificate(certificateString: String): X509Certificate {
            val certificateBytes = Base64.getDecoder().decode(certificateString)
            val certificateInputStream = ByteArrayInputStream(certificateBytes)
            val certificateFactory = CertificateFactory.getInstance("X.509")
            return certificateFactory.generateCertificate(certificateInputStream) as X509Certificate
        }

        fun keysMatch(privateKey: PrivateKey, publicKey: PublicKey): Boolean {
            val testData = "test-data".toByteArray()
            val signature = Signature.getInstance("SHA256withRSA")

            signature.initSign(privateKey)
            signature.update(testData)
            val signedData = signature.sign()

            signature.initVerify(publicKey)
            signature.update(testData)
            return signature.verify(signedData)
        }
    }
}
