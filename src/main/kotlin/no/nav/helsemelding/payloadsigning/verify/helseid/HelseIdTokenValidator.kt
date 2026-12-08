package no.nav.helsemelding.payloadsigning.verify.helseid

import arrow.core.Either
import arrow.core.raise.either
import arrow.core.raise.ensure
import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.crypto.ECDSAVerifier
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.JWKMatcher
import com.nimbusds.jose.jwk.JWKSelector
import com.nimbusds.jose.jwk.KeyUse
import com.nimbusds.jose.jwk.OctetSequenceKey
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.jwk.source.JWKSourceBuilder
import com.nimbusds.jose.proc.SecurityContext
import com.nimbusds.jose.proc.SimpleSecurityContext
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.JWTParser
import com.nimbusds.jwt.SignedJWT
import io.github.oshai.kotlinlogging.KotlinLogging
import no.nav.helsemelding.payloadsigning.config
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.helseid.util.OpenIdConfigProvider
import no.nav.helsemelding.payloadsigning.verify.helseid.util.XPathEvaluator
import no.nav.helsemelding.payloadsigning.verify.helseid.util.msgHeadNamespaceContext
import org.w3c.dom.Document
import java.net.URL
import java.text.ParseException
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.Date
import java.util.Locale

private val log = KotlinLogging.logger {}

class HelseIdTokenValidator(
    private val issuer: String = OpenIdConfigProvider.issuer,
    private val allowedClockSkewInMs: Long = config().helseId.allowedClockSkewInMs,
    private val allowedMessageGenerationGapInMs: Long = config().helseId.allowedMessageGenerationGapInMs,
    private val jwksUrl: URL = OpenIdConfigProvider.jwksUrl,
    private val helseIdJwkSource: JWKSource<SecurityContext> = JWKSourceBuilder<SecurityContext>
        .create<SecurityContext>(jwksUrl).build()
) {

    private val helseIdTokenXPath = """
        /mh:MsgHead/mh:Document/mh:RefDoc
            [mh:MsgType/@V = 'A']
            [mh:MimeType/text() = 'application/jwt' or mh:MimeType/text() = 'application/json']
        /mh:Content/bas:Base64Container
    """.trimIndent()

    fun checkJwksConnection() {
        log.info { "Checking HelseID JWKS connection to $jwksUrl" }
        check(
            helseIdJwkSource.get(
                JWKSelector(JWKMatcher.Builder().build()),
                SimpleSecurityContext()
            ).isNotEmpty()
        ) {
            "HelseID JWKS contained no keys"
        }
    }

    fun getValidatedNin(base64Token: String, messageGenerationDate: Instant): Either<VerificationError, String?> = either {
        val jwt = parseSignedJwt(base64Token).bind()
        validateHeader(jwt).bind()
        val generationDate = helseIdAttempt { Date.from(messageGenerationDate) }.bind()
        validateClaims(jwt, generationDate).bind()
        jwt.verify(helseIdJwkSource).bind()
        extractNin(jwt).bind()
    }

    fun getNin(base64Token: String): Either<VerificationError, String?> = either {
        extractNin(parseSignedJwt(base64Token).bind()).bind()
    }

    fun getNin(signedJwt: SignedJWT): Either<VerificationError, String?> = extractNin(signedJwt)

    fun getHelseIdTokenFromDocument(document: Document): Either<VerificationError, String?> = either {
        val nodes = XPathEvaluator.nodesAt(document, msgHeadNamespaceContext, helseIdTokenXPath).bind()
        when (nodes.size) {
            0 -> null
            1 -> XPathEvaluator.stringAt(nodes[0], msgHeadNamespaceContext, "text()").bind()
            else -> raise(VerificationError.HelseId("unable to determine which of the ${nodes.size} attachments that is HelseID-token"))
        }
    }

    private fun parseSignedJwt(base64Token: String): Either<VerificationError, SignedJWT> = either {
        val compactToken = if ('.' in base64Token) {
            base64Token
        } else {
            helseIdAttempt { String(Base64.getDecoder().decode(base64Token)) }.bind()
        }
        val jwt = helseIdAttempt("Failed to parse token") { JWTParser.parse(compactToken) }.bind()
        ensure(jwt is SignedJWT) { VerificationError.HelseId("token is unsigned") }
        ensure(jwt.header.algorithm in SUPPORTED_ALGORITHMS) {
            VerificationError.HelseId("Token is not signed with an approved algorithm")
        }
        jwt
    }

    private fun validateHeader(jwt: SignedJWT): Either<VerificationError, Unit> = either {
        ensure(jwt.header.type in SUPPORTED_JWT_TYPES) {
            VerificationError.HelseId("Unsupported token type ${jwt.header.type}")
        }
    }

    private fun validateClaims(jwt: SignedJWT, messageGenerationDate: Date): Either<VerificationError, Unit> = either {
        val claims = helseIdAttempt("Failed to parse claims") { jwt.jwtClaimsSet }.bind()
        validateTimestamps(claims, messageGenerationDate).bind()
        ensure(claims.issuer == issuer) { VerificationError.HelseId("Invalid issuer ${claims.issuer}") }
        validateEssentialClaims(claims).bind()
    }

    private fun validateTimestamps(claims: JWTClaimsSet, messageGenerationDate: Date): Either<VerificationError, Unit> = either {
        log.debug {
            "Message generation date: $messageGenerationDate, iat: ${claims.issueTime}, exp: ${claims.expirationTime}, nbf: ${claims.notBeforeTime}, at: ${authTime(claims)}, allowed clock skew: $allowedClockSkewInMs, allowed message generation gap: $allowedMessageGenerationGapInMs"
        }
        claims.issueTime?.let { iat ->
            ensure(messageGenerationDate.time >= iat.time - allowedClockSkewInMs) {
                VerificationError.HelseId("${timePrefix(messageGenerationDate)} is before issued time ${timePrefix(iat)}")
            }
        }
        claims.issueTime?.let { iat ->
            ensure(messageGenerationDate.time <= iat.time + allowedClockSkewInMs + allowedMessageGenerationGapInMs) {
                VerificationError.HelseId(
                    "Message generation time ${timePrefix(messageGenerationDate)}" +
                        " should be within ${allowedMessageGenerationGapInMs / 1000} seconds after" +
                        " token issued time ${timePrefix(iat)}"
                )
            }
        }
        claims.expirationTime?.let { exp ->
            ensure(messageGenerationDate.time <= exp.time + allowedClockSkewInMs) {
                VerificationError.HelseId("${timePrefix(messageGenerationDate)} is after expiry time ${timePrefix(exp)}")
            }
        }
        claims.notBeforeTime?.let { nbf ->
            ensure(messageGenerationDate.time >= nbf.time - allowedClockSkewInMs) {
                VerificationError.HelseId("${timePrefix(messageGenerationDate)} is before not-before time ${timePrefix(nbf)}")
            }
        }
        authTime(claims)?.let { at ->
            ensure(messageGenerationDate.time >= at.time - allowedClockSkewInMs) {
                VerificationError.HelseId("${timePrefix(messageGenerationDate)} is before auth-time ${timePrefix(at)}")
            }
        }
    }

    private fun validateEssentialClaims(claims: JWTClaimsSet): Either<VerificationError, Unit> = either {
        ensure(claims.getClaim(SECURITY_LEVEL_CLAIM) == SECURITY_LEVEL) {
            VerificationError.HelseId("Invalid security-level")
        }
        ensure(claims.audience.any { it in SUPPORTED_AUDIENCE }) {
            VerificationError.HelseId("Token does not contain required audience")
        }
        ensure(claims.audience.size <= 1) {
            VerificationError.HelseId("Token contains multiple audiences")
        }

        val scopes = getStringArray(claims, "scope").bind()
        ensure(scopes.any { it in SUPPORTED_SCOPES }) {
            VerificationError.HelseId("Token does not contain required scope")
        }
    }

    private fun extractNin(jwt: SignedJWT): Either<VerificationError, String?> = either {
        val claims = helseIdAttempt { jwt.jwtClaimsSet }.bind()
        getString(claims, PID_CLAIM).bind()
    }

    private fun authTime(claims: JWTClaimsSet): Date? =
        (claims.getClaim("auth_time") as? Number)?.let { Date(it.toLong()) }

    private fun getString(claims: JWTClaimsSet, name: String): Either<VerificationError, String?> =
        helseIdAttempt("failed to read claim '$name'") { claims.getStringClaim(name) }

    private fun getStringArray(claims: JWTClaimsSet, name: String): Either<VerificationError, Array<String>> =
        Either.catch<Array<String>> { claims.getStringArrayClaim(name) }.mapLeft {
            VerificationError.HelseId(
                if (it is ParseException) "failed to read claim '$name'" else it.message ?: "HelseID validation failed",
                it
            )
        }

    private fun timePrefix(date: Date): String = DATE_FMT.format(date.toInstant())

    companion object {
        private val DATE_FMT: DateTimeFormatter =
            DateTimeFormatter
                .ofPattern("EEE MMM dd HH:mm:ss zzz yyyy", Locale.US)
                .withZone(ZoneId.of("Europe/Oslo"))
        private val SUPPORTED_ALGORITHMS = listOf(
            JWSAlgorithm.RS256,
            JWSAlgorithm.RS384,
            JWSAlgorithm.RS512,
            JWSAlgorithm.PS256,
            JWSAlgorithm.PS384,
            JWSAlgorithm.PS512,
            JWSAlgorithm.ES256,
            JWSAlgorithm.ES384,
            JWSAlgorithm.ES512
        )
        internal val SUPPORTED_AUDIENCE = listOf(
            "nav:sign-message"
        )
        internal val SUPPORTED_SCOPES = listOf(
            "nav:sign-message/msghead"
        )
        private val SUPPORTED_JWT_TYPES = listOf(
            JOSEObjectType.JWT,
            JOSEObjectType("at+jwt"),
            JOSEObjectType("application/at+jwt")
        )

        private const val SECURITY_LEVEL = "4"
        private const val SECURITY_LEVEL_CLAIM = "helseid://claims/identity/security_level"
        private const val PID_CLAIM = "helseid://claims/identity/pid"
    }
}

private fun <T> helseIdAttempt(description: String? = null, block: () -> T): Either<VerificationError, T> =
    Either.catch(block).mapLeft { VerificationError.HelseId(description ?: it.message ?: "HelseID validation failed", it) }

fun SignedJWT.verify(jwkSource: JWKSource<SecurityContext>): Either<VerificationError, Boolean> = either {
    val keys = helseIdAttempt {
        jwkSource.get(
            JWKSelector(
                JWKMatcher.Builder()
                    .x509CertSHA256Thumbprint(this@verify.header.x509CertSHA256Thumbprint)
                    .keyID(this@verify.header.keyID)
                    .keyUse(KeyUse.SIGNATURE)
                    .build()
            ),
            SimpleSecurityContext()
        )
    }.bind()
    val jwk = keys.firstOrNull() ?: return@either false
    helseIdAttempt {
        this@verify.verify(
            when (jwk) {
                is RSAKey -> RSASSAVerifier(jwk.toRSAPublicKey())
                is ECKey -> ECDSAVerifier(jwk.toECPublicKey())
                is OctetSequenceKey -> com.nimbusds.jose.crypto.MACVerifier(jwk.toByteArray())
                else -> return@helseIdAttempt false
            }
        )
    }.bind()
}
