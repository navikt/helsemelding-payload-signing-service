package no.nav.helsemelding.payloadsigning.verify.validation.certificate.testutils

import arrow.core.right
import io.mockk.every
import io.mockk.mockk
import no.nav.helsemelding.payloadsigning.keystore.KeyStoreConfig
import no.nav.helsemelding.payloadsigning.verify.testutils.createX509Certificate
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.KeyStore
import java.security.cert.X509Certificate

class TestUtil {
    companion object {
        val validCertificate = createX509Certificate(this::class.java.classLoader.getResource("certificates/www.nav.no.pem")!!.readBytes())
        val expiredCertificate = createX509Certificate(this::class.java.classLoader.getResource("certificates/expired.qcevident.ca23.ssl.buypass.no.cer")!!.readBytes())
        val selfSignedCertificate = createX509Certificate(this::class.java.classLoader.getResource("certificates/cert_selfsigned.pem")!!.readBytes())

        fun createInMemoryKeyStoreConfigMock(trustedCertificates: Map<String, X509Certificate>): KeyStoreConfig {
            return mockk<KeyStoreConfig> {
                every { keyStoreType } returns "PKCS12"
                every { keyStorePass } returns "changeit"
                every { keyStoreFilePath } returns "in-memory.p12"

                every { openKeyStoreInputStream() } answers {
                    val keyStore = KeyStore.getInstance(keyStoreType)
                    keyStore.load(null, null)
                    trustedCertificates.forEach { (alias, cert) -> keyStore.setCertificateEntry(alias, cert) }
                    val outputStream = ByteArrayOutputStream()
                    keyStore.store(outputStream, keyStorePass.toCharArray())
                    ByteArrayInputStream(outputStream.toByteArray()).right()
                }
            }
        }
    }
}
