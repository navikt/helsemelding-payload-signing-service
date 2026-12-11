package no.nav.helsemelding.payloadsigning.verify.ocspstatus

import arrow.core.Either
import no.nav.helsemelding.payloadsigning.config.CertificateMetadataConfig
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1String
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x509.CertificatePolicies
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import java.security.cert.X509Certificate

private val oidSyntax = Regex("""(?:[01]\.(?:[0-9]|[1-3][0-9])|2\.(?:0|[1-9][0-9]*))(?:\.(?:0|[1-9][0-9]*))*""")
private val organizationNumberPattern = Regex("""(?:.*-\s*)?(\d{9})""")

class CertificateMetadataReader(config: CertificateMetadataConfig) {
    private val identifiers = config.businessCertificatePolicyOids.toSet().onEach {
        require(oidSyntax.matches(it)) { "Invalid OID in businessCertificatePolicyOids: '$it'" }
    }
    private val subjectAttributes = config.organizationNumberDnSearchOrder.map(::attributeOid).distinct()
    private val seid2IssuerAttribute = config.seid2OrganizationIdentifierOid.let { attribute ->
        val oid = attribute.removePrefix("OID.")
        require(attribute.startsWith("OID.") && oidSyntax.matches(oid)) {
            "Invalid seid2OrganizationIdentifierOid: '$attribute' (expected OID.<dotted identifier>)"
        }
        ASN1ObjectIdentifier(oid)
    }

    init {
        require(subjectAttributes.isNotEmpty()) { "organizationNumberDnSearchOrder must contain at least one attribute" }
    }

    internal fun classify(certificate: X509Certificate): Either<VerificationError, ClassifiedCertificate> =
        typeOf(certificate).map { ClassifiedCertificate(certificate, it, this) }

    internal fun typeOf(certificate: X509Certificate): Either<VerificationError, CertificateType> = certificateMetadata {
        val bytes = certificate.getExtensionValue(Extension.certificatePolicies.id) ?: return@certificateMetadata CertificateType.PERSONAL
        val policies = CertificatePolicies.getInstance(JcaX509ExtensionUtils.parseExtensionValue(bytes))
        val business = policies.policyInformation.any { it.policyQualifiers == null && it.policyIdentifier.id in identifiers }
        if (business) CertificateType.BUSINESS else CertificateType.PERSONAL
    }

    internal class ClassifiedCertificate(
        val certificate: X509Certificate,
        val type: CertificateType,
        private val classifiedBy: CertificateMetadataReader
    ) {
        fun typeFor(reader: CertificateMetadataReader): Either<VerificationError, CertificateType> =
            if (reader === classifiedBy) Either.Right(type) else reader.typeOf(certificate)
    }

    internal fun organizationNumber(certificate: X509Certificate, type: CertificateType): Either<VerificationError, String?> = certificateMetadata {
        if (type != CertificateType.BUSINESS) return@certificateMetadata null
        val subject = X500Name.getInstance(certificate.subjectX500Principal.encoded)
        subjectAttributes.firstNotNullOfOrNull { oid ->
            subject.valuesOf(oid).firstNotNullOfOrNull { organizationNumberPattern.matchEntire(it)?.groupValues?.get(1) }
        }
    }

    internal fun seidVersion(certificate: X509Certificate): Either<VerificationError, SEIDVersion> = certificateMetadata {
        val issuer = X500Name.getInstance(certificate.issuerX500Principal.encoded)
        val id = issuer.valuesOf(seid2IssuerAttribute).firstOrNull()
        if (id != null && id.startsWith("NTRNO", ignoreCase = true)) SEIDVersion.SEID20 else SEIDVersion.SEID10
    }
}

private fun attributeOid(attribute: String): ASN1ObjectIdentifier {
    require(attribute.isNotBlank()) { "Blank attribute in organizationNumberDnSearchOrder" }
    val oid = try {
        BCStyle.INSTANCE.attrNameToOID(attribute.trim())
    } catch (e: IllegalArgumentException) {
        throw IllegalArgumentException("Invalid attribute in organizationNumberDnSearchOrder: '$attribute'", e)
    }
    require(oidSyntax.matches(oid.id)) { "Invalid attribute OID in organizationNumberDnSearchOrder: '$attribute'" }
    return oid
}

private fun X500Name.valuesOf(oid: ASN1ObjectIdentifier): Sequence<String> =
    getRDNs(oid).asSequence()
        .flatMap { it.typesAndValues.asSequence() }
        .filter { it.type == oid }
        .mapNotNull { (it.value as? ASN1String)?.string }
