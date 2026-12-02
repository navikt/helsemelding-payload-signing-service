package no.nav.helsemelding.payloadsigning.verify.helseid.util

import javax.xml.XMLConstants
import javax.xml.namespace.NamespaceContext

val msgHeadNamespaceContext: NamespaceContext = object : NamespaceContext {

    private val prefixToUri = mapOf(
        "mh" to "http://www.kith.no/xmlstds/msghead/2006-05-24",
        "bas" to "http://www.kith.no/xmlstds/base64container"
    )

    override fun getNamespaceURI(prefix: String?): String =
        prefixToUri[prefix] ?: XMLConstants.NULL_NS_URI

    override fun getPrefix(namespaceUri: String?): String? =
        prefixToUri.entries.firstOrNull { it.value == namespaceUri }?.key

    override fun getPrefixes(namespaceUri: String?): Iterator<String> =
        prefixToUri.filterValues { it == namespaceUri }.keys.iterator()
}
