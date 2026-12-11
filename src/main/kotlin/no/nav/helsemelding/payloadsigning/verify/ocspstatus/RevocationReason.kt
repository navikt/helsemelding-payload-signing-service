package no.nav.helsemelding.payloadsigning.verify.ocspstatus

import org.bouncycastle.asn1.x509.CRLReason

enum class RevocationReason(private val code: Int) {
    UNSPECIFIED(CRLReason.unspecified),
    KEY_COMPROMISE(CRLReason.keyCompromise),
    CA_COMPROMISE(CRLReason.cACompromise),
    AFFILIATION_CHANGED(CRLReason.affiliationChanged),
    SUPERSEDED(CRLReason.superseded),
    CESSATION_OF_OPERATION(CRLReason.cessationOfOperation),
    CERTIFICATE_HOLD(CRLReason.certificateHold);

    companion object {

        fun getRevocationReason(i: Int): String {
            return entries.firstOrNull { it.code == i }?.name ?: i.toString()
        }
    }
}
