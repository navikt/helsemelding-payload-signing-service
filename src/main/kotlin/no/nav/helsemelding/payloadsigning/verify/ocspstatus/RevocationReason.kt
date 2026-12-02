package no.nav.helsemelding.payloadsigning.verify.ocspstatus

enum class RevocationReason {
    UNSPECIFIED,
    KEY_COMPROMISE,
    CA_COMPROMISE,
    AFFILIATION_CHANGED,
    SUPERSEDED,
    CESSATION_OF_OPERATION,
    CERTIFICATE_HOLD;

    companion object {

        fun getRevocationReason(i: Int): String {
            return entries.getOrNull(i)?.name ?: i.toString()
        }
    }
}
