package no.nav.helsemelding.payloadsigning.verify.ocspstatus

data class CertificateInfo(
    val serialNumber: String,
    val status: CertificateStatus,
    val type: CertificateType,
    val seid: SEIDVersion,
    val validFrom: String,
    val validTo: String,
    val issuer: String,
    val organizationNumber: String? = null,
    val nin: String? = null,
    val description: String
)

enum class CertificateStatus {
    OK, REVOKED, UNKNOWN
}

enum class CertificateType {
    PERSONAL, BUSINESS
}

enum class SEIDVersion {
    SEID10, SEID20
}
