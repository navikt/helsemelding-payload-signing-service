package no.nav.helsemelding.payloadsigning.verify.ocspstatus

import arrow.core.Either
import arrow.core.getOrElse
import arrow.core.raise.either
import io.github.oshai.kotlinlogging.KotlinLogging
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import java.security.cert.X509Certificate
import javax.naming.ldap.LdapName
import javax.naming.ldap.Rdn
import javax.security.auth.x500.X500Principal

private val log = KotlinLogging.logger {}

private val EXTRACT_ORGNO_PATTERN = Regex("""^(\d{9})$|^.*-\s*(\d{9})$""")

private val DN_TYPES_IN_SEARCHORDER = arrayOf("ou", "serialnumber", "OID.2.5.4.97", "OID.2.5.4.5", "o")

internal fun X509Certificate.getSEIDVersion(seid2OrganizationIdentifierOid: String): Either<VerificationError, SEIDVersion> = either {
    val attribute = "organizationIdentifier"
    val issuer = certificateMetadata {
        issuerX500Principal.getName(X500Principal.RFC1779, mapOf(seid2OrganizationIdentifierOid.removePrefix("OID.") to attribute))
    }.bind()
        .let { newLdapName(it).bind() }

    issuer.rdns.firstOrNull { rdn -> rdn.type == attribute }?.let {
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

internal fun X509Certificate.getOrganizationNumber(type: CertificateType): Either<VerificationError, String?> = either {
    if (type == CertificateType.BUSINESS) {
        val dn = certificateMetadata { subjectX500Principal.getName(X500Principal.RFC1779) }.bind()
        getOrganizationNumberFromDN(dn)
    } else {
        null
    }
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
