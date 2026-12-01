package no.nav.helsemelding.payloadsigning.verify.testutils

import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.w3c.dom.Document
import java.io.ByteArrayOutputStream
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.xml.transform.TransformerFactory
import javax.xml.transform.dom.DOMSource
import javax.xml.transform.stream.StreamResult

const val DEFAULT_KEY_STORE = "keystore/test_keystore2026.p12"

internal fun setupEnv() {
    System.setProperty("KEYSTORE_FILE_DEKRYPT", "src/test/resources/$DEFAULT_KEY_STORE")
    System.setProperty("KEYSTORE_FILE_SIGN", "src/test/resources/$DEFAULT_KEY_STORE")
    System.setProperty("KEYSTORE_PWD_FILE", "src/test/resources/keystore/credentials-test.json")
    System.setProperty("TRUSTSTORE_PATH", "keystore/test_truststore2026.p12")
}

internal fun Document.asByteArray(): ByteArray {
    return ByteArrayOutputStream().use {
        TransformerFactory.newInstance().newTransformer()
            .transform(DOMSource(this), StreamResult(it))
        it.toByteArray()
    }
}

private val provider = BouncyCastleProvider()
internal fun createX509Certificate(byteArray: ByteArray): X509Certificate {
    val cf = CertificateFactory.getInstance("X.509", provider)
    return try {
        cf.generateCertificate(byteArray.inputStream()) as X509Certificate
    } catch (e: CertificateException) {
        throw RuntimeException("Could not create X509Certificate from ByteArray", e)
    }
}
