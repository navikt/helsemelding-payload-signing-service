package no.nav.helsemelding.payloadsigning.verify.ocspstatus

// FIXME: Look into replacing this with CRLReason from Bouncy Castle
enum class RevocationReason(private val code: Int) {
    UNSPECIFIED(0),
    KEY_COMPROMISE(1),
    CA_COMPROMISE(2),
    AFFILIATION_CHANGED(3),
    SUPERSEDED(4),
    CESSATION_OF_OPERATION(5),
    CERTIFICATE_HOLD(6);

    companion object {

        fun getRevocationReason(i: Int): String {
            return entries.firstOrNull { it.code == i }?.name ?: i.toString()
        }
    }
}
