package no.nav.helsemelding.payloadsigning.verify.helseid.util

import arrow.core.Either
import io.kotest.assertions.arrow.core.shouldBeLeft
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.helseid.testutils.XMLUtil
import javax.xml.xpath.XPathExpressionException

class XPathEvaluatorSpec : StringSpec({
    "successful XPath without nodes returns an empty list" {
        val document = XMLUtil.createDocument("<root/>")

        XPathEvaluator.nodesAt(document, null, "/root/missing") shouldBe Either.Right(emptyList())
    }

    "blank XPath text is permitted absence" {
        val document = XMLUtil.createDocument("<root>   </root>")

        XPathEvaluator.stringAt(document, null, "/root/text()") shouldBe Either.Right(null)
    }

    "XPath text retains whitespace normalization" {
        val document = XMLUtil.createDocument("<root>  one\n   two  </root>")

        XPathEvaluator.stringAt(document, null, "/root/text()") shouldBe Either.Right("one two")
    }

    "invalid XPath is a typed failure rather than missing nodes" {
        val document = XMLUtil.createDocument("<root/>")

        val failure = XPathEvaluator.nodesAt(document, null, "[").shouldBeLeft()
            .shouldBeInstanceOf<VerificationError.HelseId>()

        failure.description shouldBe "Invalid XPath expression"
        failure.cause.shouldBeInstanceOf<XPathExpressionException>()
    }

    "invalid string XPath is a typed failure rather than absent text" {
        val document = XMLUtil.createDocument("<root/>")

        val failure = XPathEvaluator.stringAt(document, null, "[").shouldBeLeft()
            .shouldBeInstanceOf<VerificationError.HelseId>()

        failure.description shouldBe "Invalid XPath expression"
        failure.cause.shouldBeInstanceOf<XPathExpressionException>()
    }
})
