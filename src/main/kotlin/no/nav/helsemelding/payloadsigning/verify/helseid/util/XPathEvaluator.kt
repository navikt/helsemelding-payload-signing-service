package no.nav.helsemelding.payloadsigning.verify.helseid.util

import arrow.core.Either
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import org.w3c.dom.Node
import org.w3c.dom.NodeList
import javax.xml.namespace.NamespaceContext
import javax.xml.xpath.XPathConstants
import javax.xml.xpath.XPathExpression
import javax.xml.xpath.XPathFactory

object XPathEvaluator {

    private val MULTIPLE_WHITESPACE_REGEX = Regex("\\s+")
    private val xPathFactory: XPathFactory = XPathFactory.newInstance()

    fun stringAt(node: Node, namespaceContext: NamespaceContext?, xPath: String): Either<VerificationError, String?> =
        evaluateExpression(namespaceContext, xPath) { it.evaluate(node, XPathConstants.STRING) as String? }.map { result ->
            result
                ?.trim()
                ?.replace(MULTIPLE_WHITESPACE_REGEX, " ")
                ?.ifBlank { null }
        }

    fun nodesAt(node: Node, namespaceContext: NamespaceContext?, xPath: String): Either<VerificationError, List<Node>> =
        evaluateExpression(namespaceContext, xPath) { it.evaluate(node, XPathConstants.NODESET) as NodeList }.map { nodeList ->
            List(nodeList.length) { nodeList.item(it) }
        }

    private fun <T> evaluateExpression(
        namespaceContext: NamespaceContext?,
        xPathExpression: String,
        evaluate: (XPathExpression) -> T
    ): Either<VerificationError, T> = Either.catch {
        val xPath = xPathFactory.newXPath()
        if (namespaceContext != null) {
            xPath.namespaceContext = namespaceContext
        }
        evaluate(xPath.compile(xPathExpression))
    }.mapLeft { VerificationError.HelseId("Invalid XPath expression", it) }
}
