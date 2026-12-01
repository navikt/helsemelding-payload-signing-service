package no.nav.helsemelding.payloadsigning.verify.util

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import org.xml.sax.SAXException
import java.io.ByteArrayInputStream

class XMLUtilSpec : StringSpec({

    "createDocument rejects documents containing a doctype declaration" {
        val xxe = """
            <?xml version="1.0"?>
            <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
            <foo>&xxe;</foo>
        """.trimIndent()

        shouldThrow<SAXException> {
            createDocument(ByteArrayInputStream(xxe.toByteArray()))
        }
    }

    "createDocument parses namespace-aware XML" {
        val xml = """<a:foo xmlns:a="urn:test"><a:bar>baz</a:bar></a:foo>"""

        val document = createDocument(ByteArrayInputStream(xml.toByteArray()))

        document.documentElement.namespaceURI shouldBe "urn:test"
        document.getElementsByTagNameNS("urn:test", "bar").length shouldBe 1
    }
})
