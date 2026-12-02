package no.nav.helsemelding.payloadsigning.verify.helseid.util

import arrow.core.Either
import arrow.core.raise.either
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import org.w3c.dom.Node
import org.w3c.dom.NodeList
import javax.xml.namespace.NamespaceContext
import javax.xml.namespace.QName
import javax.xml.xpath.XPathConstants
import javax.xml.xpath.XPathFactory

object XPathEvaluator {

    private val xPathFactory: XPathFactory = XPathFactory.newInstance()

    fun stringAt(node: Node, namespaceContext: NamespaceContext?, xPath: String): Either<VerificationError, String?> =
        evaluateExpression(node, namespaceContext, xPath, XPathConstants.STRING).map { result ->
            (result as String?)
                ?.trim()
                ?.replace(MULTIPLE_WHITESPACE_REGEX, " ")
                ?.ifBlank { null }
        }

    fun nodesAt(node: Node, namespaceContext: NamespaceContext?, xPath: String): Either<VerificationError, List<Node>> = either {
        val nodeList = evaluateExpression(node, namespaceContext, xPath, XPathConstants.NODESET).bind() as NodeList
        val nodes = ArrayList<Node>(nodeList.length)
        for (index in 0 until nodeList.length) nodes.add(nodeList.item(index))
        nodes
    }

    private fun evaluateExpression(
        contextNode: Node,
        namespaceContext: NamespaceContext?,
        xPathExpression: String,
        expectedResultType: QName
    ): Either<VerificationError, Any> = Either.catch {
        val xPath = xPathFactory.newXPath()
        if (namespaceContext != null) {
            xPath.namespaceContext = namespaceContext
        }
        val compiledExpression = xPath.compile(xPathExpression)
        compiledExpression.evaluate(contextNode, expectedResultType)
    }.mapLeft { VerificationError.HelseId("Invalid XPath expression", it) }

    private val MULTIPLE_WHITESPACE_REGEX = Regex("\\s+")
}
