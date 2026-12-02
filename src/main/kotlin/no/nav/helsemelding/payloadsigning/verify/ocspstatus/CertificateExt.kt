package no.nav.helsemelding.payloadsigning.verify.ocspstatus

import arrow.core.Either
import arrow.core.getOrElse
import arrow.core.raise.either
import io.github.oshai.kotlinlogging.KotlinLogging
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.DLSequence
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import java.security.cert.X509Certificate
import javax.naming.ldap.LdapName
import javax.naming.ldap.Rdn
import javax.security.auth.x500.X500Principal

private val log = KotlinLogging.logger {}

private val businessPolicyIds = listOf(
    "[2.16.578.1.26.1.0.9.9]", // Nav Test CA
    "[2.16.578.1.26.1.0.3.2]", // buypass.test.policy.id.agency
    "[2.16.578.1.26.1.3.2]", // buypass.prod.policy.id.agency
    "[2.16.578.1.29.13.1.1.0]", // commfides.prod.policy.id.agency
    "[2.16.578.1.29.913.1.1.0]", // commfides.test.policy.id.agency
    "[2.16.578.1.29.13.200.1.0]" // commfides.g3.prod.policy.id.agency
)

private val EXTRACT_ORGNO_PATTERN = Regex("""^(\d{9})$|^.*-\s*(\d{9})$""")

private val DN_TYPES_IN_SEARCHORDER = arrayOf("ou", "serialnumber", "OID.2.5.4.97", "OID.2.5.4.5", "o")
internal fun X509Certificate.getSEIDVersion(): Either<VerificationError, SEIDVersion> = either {
    val seid2organizationIdentifierOID = "OID.2.5.4.97"

    val issuer = certificateMetadata { issuerX500Principal.getName(X500Principal.RFC1779) }.bind()
        .let { newLdapName(it).bind() }

    issuer.rdns.firstOrNull { rdn -> rdn.type.equals(seid2organizationIdentifierOID) }?.let {
        if (it.value.toString().startsWith("NTRNO", ignoreCase = true)) {
            return@either SEIDVersion.SEID20
        }
    }
    SEIDVersion.SEID10
}

fun X509Certificate.getExtension(oid: String): Either<VerificationError, ASN1Primitive?> = certificateMetadata {
    val value = this.getExtensionValue(oid)
    if (value == null) {
        null
    } else {
        val ap = JcaX509ExtensionUtils.parseExtensionValue(value)
        ASN1Sequence.getInstance(ap.encoded)
    }
}

internal fun X509Certificate.getOrganizationNumber(): Either<VerificationError, String?> = either {
    if (isBusinessCertificate().bind()) {
        val dn = certificateMetadata { subjectX500Principal.getName(X500Principal.RFC1779) }.bind()
        getOrganizationNumberFromDN(dn)
    } else {
        null
    }
}

internal fun X509Certificate.isBusinessCertificate(): Either<VerificationError, Boolean> = certificateMetadata {
    val bytes = this.getExtensionValue(Extension.certificatePolicies.id) ?: return@certificateMetadata false
    val octetString = ASN1Primitive.fromByteArray(bytes) as ASN1OctetString
    val policies = ASN1Primitive.fromByteArray(octetString.octets) as DLSequence
    policies.map { policy ->
        (policy as DLSequence).toString()
    }.any { it in businessPolicyIds }
}

private fun newLdapName(name: String): Either<VerificationError, LdapName> =
    Either.catch { LdapName(name) }
        .mapLeft { VerificationError.Certificate("failed to create LdapName", it) }

private fun getOrganizationNumberFromDN(dn: String): String? {
    return Either.catch {
        val name = LdapName(dn)
        DN_TYPES_IN_SEARCHORDER.forEach { type ->
            val number = getOrganizationNumberFromRDN(name.rdns, type)
            if (number != null) return@catch number
        }
        null
    }.getOrElse {
        log.warn { "Could not retrieve organization number from DN" }
        null
    }
}

internal inline fun <T> certificateMetadata(block: () -> T): Either<VerificationError, T> =
    Either.catch(block).mapLeft {
        VerificationError.OcspUnavailable(it.message ?: "Unknown error during OCSP request", it)
    }

private fun getOrganizationNumberFromRDN(rdns: List<Rdn>, type: String): String? {
    rdns.forEach { rdn ->
        if (type.equals(rdn.type, ignoreCase = true)) {
            val match = EXTRACT_ORGNO_PATTERN.matchEntire(rdn.value as String)
            if (match != null) return match.groups[2]?.value ?: match.groups[1]?.value
        }
    }
    return null
}
