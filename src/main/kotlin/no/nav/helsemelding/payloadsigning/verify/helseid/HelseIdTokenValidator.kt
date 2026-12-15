package no.nav.helsemelding.payloadsigning.verify.helseid

import arrow.core.Either
import arrow.core.raise.either
import arrow.core.raise.ensure
import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSVerifier
import com.nimbusds.jose.crypto.ECDSAVerifier
import com.nimbusds.jose.crypto.MACVerifier
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.JWK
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
import kotlinx.datetime.format
import kotlinx.datetime.format.DateTimeComponents
import kotlinx.datetime.offsetAt
import no.nav.helsemelding.payloadsigning.config
import no.nav.helsemelding.payloadsigning.verify.error.VerificationError
import no.nav.helsemelding.payloadsigning.verify.helseid.util.MsgHeadReader
import no.nav.helsemelding.payloadsigning.verify.helseid.util.OpenIdConfigProvider
import no.nav.helsemelding.payloadsigning.verify.util.OSLO_TIME_ZONE
import no.nav.helsemelding.payloadsigning.verify.util.atMillisecondPrecision
import no.nav.helsemelding.payloadsigning.verify.util.toKotlinInstant
import org.w3c.dom.Document
import java.net.URL
import java.text.ParseException
import java.util.Base64
import kotlin.time.Duration
import kotlin.time.Instant

private val log = KotlinLogging.logger {}

class HelseIdTokenValidator(
    private val issuer: String = OpenIdConfigProvider.issuer,
    private val allowedClockSkewInMs: Duration = config().helseId.allowedClockSkewInMs,
    private val allowedMessageGenerationGapInMs: Duration = config().helseId.allowedMessageGenerationGapInMs,
    private val jwksUrl: URL = OpenIdConfigProvider.jwksUrl,
    private val helseIdJwkSource: JWKSource<SecurityContext> = JWKSourceBuilder.create<SecurityContext>(jwksUrl).build()
) {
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
        val claims = helseIdAttempt("Failed to parse claims") { jwt.jwtClaimsSet }.bind()
        validateClaims(claims, messageGenerationDate.atMillisecondPrecision()).bind()
        jwt.verify(helseIdJwkSource).bind()
        extractNin(claims).bind()
    }

    fun getNin(base64Token: String): Either<VerificationError, String?> = either {
        extractNin(parseSignedJwt(base64Token).bind()).bind()
    }

    fun getNin(signedJwt: SignedJWT): Either<VerificationError, String?> = extractNin(signedJwt)

    fun getHelseIdTokenFromDocument(document: Document): Either<VerificationError, String?> =
        MsgHeadReader.readToken(document)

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

    private fun validateClaims(claims: JWTClaimsSet, messageGenerationDate: Instant): Either<VerificationError, Unit> = either {
        validateTimestamps(claims, messageGenerationDate).bind()
        ensure(claims.issuer == issuer) { VerificationError.HelseId("Invalid issuer ${claims.issuer}") }
        validateEssentialClaims(claims).bind()
    }

    private fun validateTimestamps(claims: JWTClaimsSet, messageGenerationDate: Instant): Either<VerificationError, Unit> = either {
        val issueTime = claims.issueTime?.toKotlinInstant()
        val expirationTime = claims.expirationTime?.toKotlinInstant()
        val notBeforeTime = claims.notBeforeTime?.toKotlinInstant()
        val authTime = (claims.getClaim("auth_time") as? Number)?.let { Instant.fromEpochSeconds(it.toLong()) }
        log.debug {
            "Message generation date: $messageGenerationDate, iat: $issueTime, exp: $expirationTime, nbf: $notBeforeTime, at: $authTime, allowed clock skew: $allowedClockSkewInMs, allowed message generation gap: $allowedMessageGenerationGapInMs"
        }
        issueTime?.let { validateIssueWindow(it, messageGenerationDate).bind() }
        expirationTime?.let { exp ->
            ensure(messageGenerationDate <= exp + allowedClockSkewInMs) {
                VerificationError.HelseId("${timePrefix(messageGenerationDate)} is after expiry time ${timePrefix(exp)}")
            }
        }
        notBeforeTime?.let { nbf ->
            ensure(messageGenerationDate >= nbf - allowedClockSkewInMs) {
                VerificationError.HelseId("${timePrefix(messageGenerationDate)} is before not-before time ${timePrefix(nbf)}")
            }
        }
        authTime?.let { at ->
            ensure(messageGenerationDate >= at - allowedClockSkewInMs) {
                VerificationError.HelseId("${timePrefix(messageGenerationDate)} is before auth-time ${timePrefix(at)}")
            }
        }
    }

    private fun validateIssueWindow(issueTime: Instant, messageGenerationDate: Instant): Either<VerificationError, Unit> = either {
        ensure(messageGenerationDate >= issueTime - allowedClockSkewInMs) {
            VerificationError.HelseId("${timePrefix(messageGenerationDate)} is before issued time ${timePrefix(issueTime)}")
        }
        ensure(messageGenerationDate <= issueTime + allowedClockSkewInMs + allowedMessageGenerationGapInMs) {
            VerificationError.HelseId(
                "Message generation time ${timePrefix(messageGenerationDate)}" +
                    " should be within ${allowedMessageGenerationGapInMs.inWholeSeconds} seconds after" +
                    " token issued time ${timePrefix(issueTime)}"
            )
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
        extractNin(claims).bind()
    }

    private fun extractNin(claims: JWTClaimsSet): Either<VerificationError, String?> =
        getString(claims, PID_CLAIM)

    private fun getString(claims: JWTClaimsSet, name: String): Either<VerificationError, String?> =
        helseIdAttempt("failed to read claim '$name'") { claims.getStringClaim(name) }

    private fun getStringArray(claims: JWTClaimsSet, name: String): Either<VerificationError, Array<String>> =
        Either.catch<Array<String>> { claims.getStringArrayClaim(name) }.mapLeft {
            VerificationError.HelseId(
                if (it is ParseException) "failed to read claim '$name'" else it.message ?: "HelseID validation failed",
                it
            )
        }

    private fun timePrefix(time: Instant): String =
        time.format(DateTimeComponents.Formats.ISO_DATE_TIME_OFFSET, OSLO_TIME_ZONE.offsetAt(time))

    companion object {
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
    val jwk = findVerificationKey(header, jwkSource).bind() ?: return@either false
    helseIdAttempt {
        val verifier = verifierFor(jwk) ?: return@helseIdAttempt false
        this@verify.verify(verifier)
    }.bind()
}

private fun findVerificationKey(header: JWSHeader, jwkSource: JWKSource<SecurityContext>): Either<VerificationError, JWK?> =
    helseIdAttempt { jwkSource.get(selectorFor(header), SimpleSecurityContext()) }
        .map { it.firstOrNull() }

private fun selectorFor(header: JWSHeader): JWKSelector = JWKSelector(
    JWKMatcher.Builder()
        .x509CertSHA256Thumbprint(header.x509CertSHA256Thumbprint)
        .keyID(header.keyID)
        .keyUse(KeyUse.SIGNATURE)
        .build()
)

private fun verifierFor(key: JWK): JWSVerifier? = when (key) {
    is RSAKey -> RSASSAVerifier(key.toRSAPublicKey())
    is ECKey -> ECDSAVerifier(key.toECPublicKey())
    is OctetSequenceKey -> MACVerifier(key.toByteArray())
    else -> null
}
