package no.nav.helsemelding.payloadsigning.verify.ocspstatus

import arrow.core.Either
import arrow.core.raise.either
import io.github.oshai.kotlinlogging.KotlinLogging
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Object
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.ExtensionsGenerator
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.ocsp.BasicOCSPResp
import java.io.IOException
import java.math.BigInteger
import java.security.cert.X509Certificate

private val log = KotlinLogging.logger {}

internal fun X509Certificate.getAuthorityInfoAccessObject(certificateChain: Array<X509CertificateHolder>): Either<VerificationError, ASN1Object?> = either {
    var authorityInfoAccess = getExtension(Extension.authorityInfoAccess.id).bind()
    var i = 0
    while (authorityInfoAccess == null && i < certificateChain.size) {
        authorityInfoAccess = certificateMetadata {
            certificateChain[i].getExtension(Extension.authorityInfoAccess)?.let {
                ASN1Sequence.getInstance(it.parsedValue)
            }
        }.bind()
        i++
    }
    authorityInfoAccess
}

internal fun ExtensionsGenerator.addServiceLocator(
    certificate: X509Certificate,
    provider: X500Name,
    certificateChain: Array<X509CertificateHolder>
): Either<VerificationError, Unit> = either {
    val authorityInfoAccess = certificate.getAuthorityInfoAccessObject(certificateChain).bind()
    certificateMetadata {
        authorityInfoAccess?.let {
            val vector = ASN1EncodableVector().apply {
                add(it.toASN1Primitive())
                add(provider)
            }
            this@addServiceLocator.addExtension(
                OCSPObjectIdentifiers.id_pkix_ocsp_service_locator,
                false,
                DEROctetString(DERSequence(vector))
            )
        }
        Unit
    }.bind()
}

internal fun ExtensionsGenerator.addNonceExtension() {
    this.addExtension(
        OCSPObjectIdentifiers.id_pkix_ocsp_nonce,
        false,
        DEROctetString(BigInteger.valueOf(System.currentTimeMillis()).toByteArray())
    )
}

val ssnPolicyID = ASN1ObjectIdentifier("2.16.578.1.16.3.2")
internal fun ExtensionsGenerator.addSsnExtension() = this.addExtension(ssnPolicyID, false, DEROctetString(byteArrayOf(0)))

internal fun getSSN(bresp: BasicOCSPResp): Either<VerificationError, String> = either {
    val response = certificateMetadata { bresp.responses[0] }.bind()
    var ssn = getSSN(certificateMetadata { response.getExtension(ssnPolicyID) }.bind()).bind()
    if ("" == ssn) {
        ssn = getSSN(certificateMetadata { bresp.getExtension(ssnPolicyID) }.bind()).bind()
    }
    ssn
}

private fun getSSN(ssnExtension: Extension?): Either<VerificationError, String> {
    ssnExtension ?: return Either.Right("".also { log.warn { "OCSP national identity number extension is null" } })
    return Either.catch {
        String(ssnExtension.extnValue.encoded).replace(Regex("\\D"), "")
    }.mapLeft {
        if (it is IOException) {
            VerificationError.OcspValidation("Failed to extract SSN", it)
        } else {
            VerificationError.OcspUnavailable(it.message ?: "Unknown error during OCSP request", it)
        }
    }
}
