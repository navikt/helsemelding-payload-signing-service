package no.nav.helsemelding.payloadsigning.verify.util

import io.kotest.assertions.arrow.core.shouldBeLeft
import io.kotest.assertions.arrow.core.shouldBeRight
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import org.xml.sax.SAXException

class XMLUtilSpec : StringSpec({

    "createDocument returns a SAX error for documents containing a doctype declaration" {
        val xml = "<!DOCTYPE foo><foo/>"

        createDocument(xml.byteInputStream()).shouldBeLeft().shouldBeInstanceOf<SAXException>()
    }

    "createDocument parses namespace-aware XML" {
        val xml = """<a:foo xmlns:a="urn:test"><a:bar>baz</a:bar></a:foo>"""

        val document = createDocument(xml.byteInputStream()).shouldBeRight()

        document.documentElement.namespaceURI shouldBe "urn:test"
        document.getElementsByTagNameNS("urn:test", "bar").length shouldBe 1
    }
})
