package no.nav.helsemelding.payloadsigning.verify.validation.certificate

data class CertificateAuthority(
    val dn: String,
    val issuer: String? = null,
    val ocspUrl: String,
    val crlUrl: String? = null
)
