package no.nav.helsemelding.payloadsigning.verify.ocspstatus

import arrow.core.Either
import arrow.core.raise.catch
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
import java.io.IOException
import java.math.BigInteger
import java.security.cert.X509Certificate

private val log = KotlinLogging.logger {}

internal fun X509Certificate.getAuthorityInfoAccessObject(certificateChain: Array<X509CertificateHolder>): Either<VerificationError, ASN1Object?> = either {
    getExtension(Extension.authorityInfoAccess.id).bind()?.let { return@either it }
    for (holder in certificateChain) {
        val access = certificateMetadata {
            holder.getExtension(Extension.authorityInfoAccess)?.let {
                ASN1Sequence.getInstance(it.parsedValue)
            }
        }.bind()
        if (access != null) return@either access
    }
    null
}

internal fun ExtensionsGenerator.addServiceLocator(
    certificate: X509Certificate,
    provider: X500Name,
    certificateChain: Array<X509CertificateHolder>
): Either<VerificationError, Unit> = either {
    val authorityInfoAccess = certificate.getAuthorityInfoAccessObject(certificateChain).bind() ?: return@either
    certificateMetadata {
        this@addServiceLocator.addExtension(
            OCSPObjectIdentifiers.id_pkix_ocsp_service_locator,
            false,
            encodeServiceLocator(authorityInfoAccess, provider)
        )
    }.bind()
}

private fun encodeServiceLocator(authorityInfoAccess: ASN1Object, provider: X500Name): DEROctetString {
    val elements = ASN1EncodableVector().apply {
        add(authorityInfoAccess.toASN1Primitive())
        add(provider)
    }
    return DEROctetString(DERSequence(elements))
}

internal fun ExtensionsGenerator.addNonceExtension(): Either<Throwable, Unit> = Either.catch {
    addExtension(
        OCSPObjectIdentifiers.id_pkix_ocsp_nonce,
        false,
        DEROctetString(BigInteger.valueOf(System.currentTimeMillis()).toByteArray())
    )
}

val ssnPolicyID = ASN1ObjectIdentifier("2.16.578.1.16.3.2")

internal fun ExtensionsGenerator.addSsnExtension(): Either<Throwable, Unit> = Either.catch {
    addExtension(ssnPolicyID, false, DEROctetString(byteArrayOf(0)))
}

internal fun getSSN(response: ValidatedOcspResponse): Either<VerificationError, String> = either {
    var ssn = getSSN(certificateMetadata { response.single.getExtension(ssnPolicyID) }.bind()).bind()
    if ("" == ssn) {
        ssn = getSSN(certificateMetadata { response.basic.getExtension(ssnPolicyID) }.bind()).bind()
    }
    ssn
}

private fun getSSN(ssnExtension: Extension?): Either<VerificationError, String> = either {
    catch({
        ssnExtension?.extnValue?.encoded?.decodeToString()?.filter(Char::isDigit)
    }) {
        raise(
            if (it is IOException) {
                VerificationError.OcspValidation("Failed to extract SSN", it)
            } else {
                VerificationError.OcspUnavailable(
                    it.message ?: "Unknown error during OCSP request",
                    it
                )
            },
        )
    } ?: run {
        log.warn { "OCSP national identity number extension is null" }
        ""
    }
}
