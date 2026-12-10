package no.nav.helsemelding.payloadsigning.verify.validation.certificate

import arrow.core.Either
import io.ktor.client.HttpClient
import io.ktor.client.call.body
import io.ktor.client.request.get
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.util.createCRLFile
import org.bouncycastle.asn1.x500.X500Name
import org.slf4j.LoggerFactory
import java.security.cert.X509CRL

class CRLRetriever(
    private val httpClient: HttpClient,
    private val issuerList: Map<String, String>
) {
    private val log = LoggerFactory.getLogger(CRLRetriever::class.java)

    suspend fun updateAllCRLs(): List<CRL> {
        log.info("Updating all CRLs...")
        return coroutineScope {
            issuerList.map { (issuerDn, url) ->
                async(Dispatchers.IO) { loadIssuerCrl(issuerDn, url) }
            }.awaitAll()
        }
    }

    private suspend fun loadIssuerCrl(issuerDn: String, url: String): CRL {
        log.info("Updating CRL for <$issuerDn>")
        val issuer = X500Name(issuerDn)
        val file = updateCRL(url).fold(
            ifLeft = {
                log.warn("Failed to update CRL from <$url>")
                null
            },
            ifRight = { it }
        )
        return CRL(issuer, url, file)
    }

    // FIXME: Move catch down to createCRLFile
    suspend fun updateCRL(crlUrl: String): Either<VerificationError.Crl, X509CRL> =
        Either.catch {
            createCRLFile(
                httpClient.get(crlUrl).body<ByteArray>()
            ).also {
                log.info("CRL from <$crlUrl> updated")
            }
        }.mapLeft {
            VerificationError.Crl("Could not update CRL from $crlUrl", it)
        }
}
