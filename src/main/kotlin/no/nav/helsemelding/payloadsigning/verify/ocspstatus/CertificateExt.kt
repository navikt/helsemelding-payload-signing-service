package no.nav.helsemelding.payloadsigning.verify.ocspstatus

import arrow.core.Either
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import java.security.cert.X509Certificate

fun X509Certificate.getExtension(oid: String): Either<VerificationError, ASN1Primitive?> = certificateMetadata {
    val value = this.getExtensionValue(oid)
    if (value == null) {
        null
    } else {
        val ap = JcaX509ExtensionUtils.parseExtensionValue(value)
        ASN1Sequence.getInstance(ap.encoded)
    }
}

internal inline fun <T> certificateMetadata(block: () -> T): Either<VerificationError, T> =
    Either.catch(block).mapLeft {
        VerificationError.OcspUnavailable(it.message ?: "Unknown error during OCSP request", it)
    }
