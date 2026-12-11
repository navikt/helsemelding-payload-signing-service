package no.nav.helsemelding.payloadsigning.verify.util

import arrow.core.Either
import arrow.core.raise.either
import arrow.core.raise.ensure
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import org.apache.xml.security.signature.XMLSignature
import org.apache.xml.security.utils.Constants
import org.w3c.dom.Document
import org.w3c.dom.Element
import java.io.InputStream
import java.security.cert.X509Certificate
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory

fun Document.retrieveSignatureElement(): Either<VerificationError, XMLSignature> = either {
    val node = signatureNode().bind()
    Either.catch { XMLSignature(node, Constants.SignatureSpecNS) }
        .mapLeft { VerificationError.Xml("Invalid XML signature", it) }
        .bind()
}

private fun Document.signatureNode(): Either<VerificationError, Element> = either {
    // Rule IDs 363, 42, 32
    val nodes = getElementsByTagNameNS(Constants.SignatureSpecNS, Constants._TAG_SIGNATURE)
    // Rule IDs 45, 52
    ensure(nodes.length == 1) {
        VerificationError.Signature("No signature element found in payload")
    }
    nodes.item(0) as Element
}

fun XMLSignature.retrievePublicX509Certificate(): Either<VerificationError, X509Certificate> = either {
    Either.catch { keyInfo.x509Certificate }
        .mapLeft {
            VerificationError.Certificate(
                "Failed to retrieve public X509 certificate from signature element",
                it
            )
        }
        .bind()
}

fun createDocument(inputstream: InputStream): Either<Throwable, Document> = Either.catch {
    val dbf = DocumentBuilderFactory.newInstance()
    dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
    dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
    dbf.setFeature("http://xml.org/sax/features/external-general-entities", false)
    dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false)
    dbf.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false)
    dbf.isXIncludeAware = false
    dbf.isExpandEntityReferences = false
    dbf.isNamespaceAware = true
    dbf.newDocumentBuilder().parse(inputstream)
}
