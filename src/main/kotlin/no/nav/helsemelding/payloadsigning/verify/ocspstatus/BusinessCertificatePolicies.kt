package no.nav.helsemelding.payloadsigning.verify.ocspstatus

import arrow.core.Either
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import org.bouncycastle.asn1.x509.CertificatePolicies
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import java.security.cert.X509Certificate

private val oidSyntax = Regex("""(?:[01]\.(?:[0-9]|[1-3][0-9])|2\.(?:0|[1-9][0-9]*))(?:\.(?:0|[1-9][0-9]*))*""")

class BusinessCertificatePolicies(oids: List<String>) {
    private val identifiers = oids.toSet().onEach {
        require(oidSyntax.matches(it)) { "Invalid OID in businessCertificatePolicyOids: '$it'" }
    }

    internal fun typeOf(certificate: X509Certificate): Either<VerificationError, CertificateType> = certificateMetadata {
        val bytes = certificate.getExtensionValue(Extension.certificatePolicies.id) ?: return@certificateMetadata CertificateType.PERSONAL
        val policies = CertificatePolicies.getInstance(JcaX509ExtensionUtils.parseExtensionValue(bytes))
        val business = policies.policyInformation.any { it.policyQualifiers == null && it.policyIdentifier.id in identifiers }
        if (business) CertificateType.BUSINESS else CertificateType.PERSONAL
    }
}
