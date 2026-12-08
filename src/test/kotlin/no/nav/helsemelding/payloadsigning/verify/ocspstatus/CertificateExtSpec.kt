package no.nav.helsemelding.payloadsigning.verify.ocspstatus

import arrow.core.Either
import io.kotest.assertions.arrow.core.shouldBeLeft
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.mockk.every
import io.mockk.mockk
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.x509.AccessDescription
import org.bouncycastle.asn1.x509.AuthorityInformationAccess
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.cert.X509CertificateHolder
import java.security.cert.X509Certificate

class CertificateExtSpec : StringSpec({
    "absent extension is distinct from a malformed extension" {
        val cert = mockk<X509Certificate>()
        every { cert.getExtensionValue(Extension.authorityInfoAccess.id) } returns null
        cert.getExtension(Extension.authorityInfoAccess.id) shouldBe Either.Right(null)

        every { cert.getExtensionValue(Extension.authorityInfoAccess.id) } returns byteArrayOf(1, 2, 3)
        cert.getExtension(Extension.authorityInfoAccess.id).shouldBeLeft()
            .shouldBeInstanceOf<VerificationError.OcspUnavailable>()
    }

    "authority information access lookup skips absent chain extensions and parses a holder extension" {
        val cert = mockk<X509Certificate> {
            every { getExtensionValue(Extension.authorityInfoAccess.id) } returns null
        }
        val absent = mockk<X509CertificateHolder> {
            every { getExtension(Extension.authorityInfoAccess) } returns null
        }
        val authorityInfoAccess = AuthorityInformationAccess(
            AccessDescription.id_ad_ocsp,
            GeneralName(GeneralName.uniformResourceIdentifier, "http://localhost/ocsp")
        )
        val issuer = mockk<X509CertificateHolder> {
            every { getExtension(Extension.authorityInfoAccess) } returns Extension(
                Extension.authorityInfoAccess,
                false,
                DEROctetString(authorityInfoAccess.encoded)
            )
        }

        cert.getAuthorityInfoAccessObject(arrayOf(absent, issuer)) shouldBe
            Either.Right(authorityInfoAccess.toASN1Primitive())
    }

    "malformed authority information access in a chain holder is a typed failure" {
        val cert = mockk<X509Certificate> {
            every { getExtensionValue(Extension.authorityInfoAccess.id) } returns null
        }
        val issuer = mockk<X509CertificateHolder> {
            every { getExtension(Extension.authorityInfoAccess) } returns Extension(
                Extension.authorityInfoAccess,
                false,
                DEROctetString(byteArrayOf(1, 2, 3))
            )
        }

        cert.getAuthorityInfoAccessObject(arrayOf(issuer)).shouldBeLeft()
            .shouldBeInstanceOf<VerificationError.OcspUnavailable>()
    }
})
