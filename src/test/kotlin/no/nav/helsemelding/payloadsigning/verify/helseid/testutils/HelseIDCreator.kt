package no.nav.helsemelding.payloadsigning.verify.helseid.testutils

import com.nimbusds.jose.JOSEException
import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSObject
import com.nimbusds.jose.JWSSigner
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.crypto.MACSigner
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.JWK
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.KeyUse
import com.nimbusds.jose.jwk.OctetSequenceKey
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.util.Base64URL
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import no.nav.helsemelding.payloadsigning.verify.helseid.HelseIdTokenValidator
import java.net.URI
import java.security.KeyStore
import java.security.MessageDigest
import java.security.NoSuchAlgorithmException
import java.security.interfaces.RSAPublicKey
import java.util.Base64
import java.util.Date
import java.util.UUID
import kotlin.math.floor

private const val TEST_ISSUER = "https://helseid-sts.test.nhn.no"

class HelseIDCreator(pathToKeystore: String, keystoreType: String = "jks", private val password: CharArray) {

    private val MS_IN_A_DAY = 24 * 60 * 60 * 1000
    private val EXPIRATION_DAYS = 100L

    private val keyStore: KeyStore = SecurityUtils.createKeyStore(pathToKeystore, keystoreType, password)

    fun docsignerValidator(): HelseIdTokenValidator {
        val certificate = SecurityUtils.getCertificate(keyStore, "docsigner")
        val publicKey = RSAKey.Builder(certificate.publicKey as RSAPublicKey)
            .keyUse(KeyUse.SIGNATURE)
            .keyID(X509Utils.thumbprintHex(certificate, "SHA-1"))
            .x509CertSHA256Thumbprint(Base64URL.encode(X509Utils.thumbprint(certificate)))
            .build()
        val localKeys = JWKSet(publicKey)

        return HelseIdTokenValidator(
            issuer = TEST_ISSUER,
            jwksUrl = URI.create("http://127.0.0.1/unused").toURL(),
            helseIdJwkSource = JWKSource { selector, _ -> selector.select(localKeys) }
        )
    }

    fun getToken(
        alias: String? = null,
        pid: String?,
        audiences: List<String> = listOf(HelseIdTokenValidator.SUPPORTED_AUDIENCE.first()),
        scopes: List<String> = listOf(HelseIdTokenValidator.SUPPORTED_SCOPES.first()),
        algorithm: JWSAlgorithm = JWSAlgorithm.RS256,
        type: JOSEObjectType = JOSEObjectType.JWT,
        jwk: JWK? = null
    ): String {
        return getSignedJWT(alias, pid, audiences, scopes, algorithm, type, jwk).serialize()
    }

    private fun getSignedJWT(
        alias: String? = null,
        pid: String?,
        audiences: List<String>,
        scopes: List<String>,
        algorithm: JWSAlgorithm,
        type: JOSEObjectType,
        jwk: JWK?
    ): SignedJWT {
        val claimsSet = createClaimSet(pid, audiences, scopes)
        return when {
            alias != null -> signWithCertificate(alias, algorithm, type, claimsSet)
            jwk != null -> signWithJWK(algorithm, type, jwk, claimsSet)
            else -> throw IllegalArgumentException("need alias or jwk to sign")
        }
    }

    private fun createClaimSet(
        pid: String?,
        audiences: List<String>,
        scopes: List<String>
    ): JWTClaimsSet? {
        val now = Date()
        val expirationTime = Date(now.time + MS_IN_A_DAY * EXPIRATION_DAYS)
        val clientId = UUID.randomUUID().toString()
        val claimsSet = JWTClaimsSet.Builder()
            .subject(hash(clientId + pid.orEmpty()))
            .issuer(TEST_ISSUER)
            .expirationTime(expirationTime)
            .audience(
                audiences
            )
            .issueTime(now)
            .notBeforeTime(now)
            .claim("client_id", clientId)
            .claim("auth_time", floor(now.time / 1000.0))
            .claim("iat", floor(now.time / 1000.0))
            .claim("idp", "testidp-oidc")
            .claim("helseid://claims/identity/security_level", "4")
            .claim("helseid://claims/hpr/hpr_number", listOf("431001110"))
            .apply { pid?.let { claim("helseid://claims/identity/pid", it) } }
            .claim("amr", listOf("pwd"))
            .claim(
                "scope",
                scopes
            )
            .build()
        return claimsSet
    }

    private fun signWithJWK(
        algorithm: JWSAlgorithm,
        type: JOSEObjectType,
        jwk: JWK,
        claimsSet: JWTClaimsSet?
    ): SignedJWT {
        val signedJWT = SignedJWT(
            JWSHeader.Builder(algorithm)
                .type(type)
                .keyID(jwk.keyID)
                .x509CertSHA256Thumbprint(jwk.computeThumbprint())
                .build(),
            claimsSet
        )
        return doSign(signedJWT, jwk)
    }

    private fun signWithCertificate(
        alias: String,
        algorithm: JWSAlgorithm,
        type: JOSEObjectType,
        claimsSet: JWTClaimsSet?
    ): SignedJWT {
        val certificate = SecurityUtils.getCertificate(keyStore, alias)
        val signedJWT = SignedJWT(
            JWSHeader.Builder(algorithm)
                .type(type)
                .keyID(X509Utils.thumbprintHex(certificate, "SHA-1"))
                .x509CertSHA256Thumbprint(Base64URL.encode(X509Utils.thumbprint(certificate)))
                .build(),
            claimsSet
        )
        return doSign(signedJWT, alias)
    }

    private fun <T : JWSObject?> doSign(jwsObject: T, alias: String): T {
        val signer: JWSSigner = signWithCertificate(alias)
        try {
            jwsObject!!.sign(signer)
        } catch (e: JOSEException) {
            throw RuntimeException("failed to sign", e)
        }
        return jwsObject
    }

    private fun <T : JWSObject?> doSign(jwsObject: T, jwk: JWK): T {
        val signer: JWSSigner = signer(jwk)
        try {
            jwsObject!!.sign(signer)
        } catch (e: JOSEException) {
            throw RuntimeException("failed to sign", e)
        }
        return jwsObject
    }

    private fun signWithCertificate(alias: String): JWSSigner =
        RSASSASigner(SecurityUtils.getPrivateKey(keyStore, password, alias))

    private fun signer(jwk: JWK): JWSSigner =
        when (jwk.algorithm) {
            JWSAlgorithm.RS256, JWSAlgorithm.RS384, JWSAlgorithm.RS512,
            JWSAlgorithm.PS256, JWSAlgorithm.PS384, JWSAlgorithm.PS512 -> RSASSASigner(jwk.toRSAKey().toRSAPrivateKey())

            JWSAlgorithm.ES256, JWSAlgorithm.ES384, JWSAlgorithm.ES512 -> ECDSASigner(jwk.toECKey().toECPrivateKey())
            JWSAlgorithm.HS256, JWSAlgorithm.HS384, JWSAlgorithm.HS512 -> MACSigner(jwk as OctetSequenceKey)
            else -> throw RuntimeException("unsupported algorithm")
        }

    private fun hash(text: String): String {
        val salt = "MySuperSecretSalt"
        return try {
            val md = MessageDigest.getInstance("SHA-256")
            Base64.getEncoder().encodeToString(md.digest((text + salt).toByteArray()))
        } catch (e: NoSuchAlgorithmException) {
            throw RuntimeException("failed to hash string", e)
        }
    }
}
