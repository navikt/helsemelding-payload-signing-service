# helsemelding-payload-signing-service

This service signs outgoing XML health messages and verifies incoming ones. Signing adds a signature; verification checks an existing signature and identifies the signer where possible. Neither operation encrypts the message.

| What you want to do | Endpoint | What you get back |
|---|---|---|
| Sign outgoing XML with the service's signing key | `POST /payload` | `PayloadResponse.bytes`: the signed XML |
| Verify incoming signed XML | `POST /verify` | `IncomingPayloadResponse.processedPayload`: the **original XML bytes** and available signer identifiers |

Both endpoints take a [`PayloadRequest`](payload-signing-model/src/main/kotlin/no/nav/helsemelding/payloadsigning/model/PayloadRequest.kt) with `direction` and `bytes`. Both require an HTTP bearer token. The **caller** is the application identified by that token. The **signer** is the person or organization behind the XML signature. A HelseID token *inside* the XML can identify the signer; it does not authorize the HTTP request.

[Read a response](#reading-a-verification-response) · [Follow the verification flow](#how-verification-works) · [Inspect test certificates](#understanding-the-test-setup)

## Reading a verification response

| HTTP status | What it means |
|---|---|
| `200 OK` | `processedPayload.bytes` is unchanged. `signedByOrg` is the organization number from the certificate, if present; `signedByPid` is the personal ID, when available. |
| `400 Bad Request` | Verification failed. There is no processed payload. Read `error.code` and `error.description`. |
| `401 Unauthorized` | The caller's bearer token was missing or rejected. The service did not verify the XML. |

**Success** (excerpt; the original byte array and null fields are omitted for readability):

```json
{
  "processedPayload": {
    "signedByPid": "<test signer's personal ID>"
  }
}
```

**Failure** (XML with no signature):

```json
{
  "error": {
    "code": "SIGNATURE_VERIFICATION_FAILURE",
    "description": "No signature element found in payload"
  }
}
```

`SIGNATURE_VERIFICATION_FAILURE` covers XML, signature, certificate, revocation-list, HelseID, and OCSP failures, including an unavailable OCSP responder. Only an unexpected verification error maps to `UNKNOWN`. The [response model](src/main/kotlin/no/nav/helsemelding/payloadsigning/verify/model/model/Payload.kt) and [error mapping](src/main/kotlin/no/nav/helsemelding/payloadsigning/verify/error/VerificationError.kt) define the contract.

## How verification works

After authenticating the caller, the service checks two things before it looks up the signer's identity:

1. **Has the signed content changed since the message was signed?** The partner signs the XML with a private key. The service uses the public key in the embedded certificate to verify the signature against the XML it received. If someone changes a value in the signed content, the original signature no longer verifies. A successful check confirms the signed content is intact; it does not, by itself, tell the service whose key signed it.
2. **Can the service trust that public key?** A certificate authority (CA), such as Buypass or Commfides, signs the **certificate** to confirm that the key belongs to the person or organization named in it. The service checks the certificate's validity dates, follows the chain to a trusted CA, and checks the issuer's revocation list.

### Main flow: Verifying an incoming message

```mermaid
flowchart LR
    xml["Incoming signed XML"] --> signature{"XML signature valid?"}
    signature -->|No| fail["400: verification error"]
    signature -->|Yes| cert{"Certificate valid, trusted and not revoked?"}
    cert -->|No| fail
    cert -->|Yes| identity["Continue to Flow 1: check HelseID for a personal ID"]
    identity -->|Success| ok["200: original bytes and available IDs"]
    identity -->|Error| fail
```

For the personal ID, start with [Flow 1: HelseID](#flow-1-does-helseid-identify-the-signer). Continue to [Flow 2: OCSP](#flow-2-can-the-certificate-issuer-supply-the-id) only if the message has no token or an accepted token has no personal ID.

The service connects directly to HelseID and the configured CRL and OCSP endpoints. When changing a host or port in dev, update the [NAIS outbound rules](.nais/payload-signing-service-dev.yaml) too.

### Flow 1: Does HelseID identify the signer?

A HelseID token is a signed statement that may contain the signer's personal ID. The service checks the token's issuer, intended use and timing against the time the XML message was generated. If the accepted token supplies an ID, the service returns it in `processedPayload.signedByPid`. No OCSP lookup is needed.

```mermaid
flowchart LR
    start{"Does HelseID identify the signer?"}
    start -->|Token present| check["Check issuer, signing purpose and timing"]
    start -->|Ambiguous token| fail["400: reject message"]
    check -->|Validation error| fail
    check -->|Accepted| id{"Personal ID in token?"}
    id -->|Yes| ok["200: return ID from token"]
    id -->|No| fallback["Continue to flow 2: OCSP"]
    start -->|No token| fallback
```

No token is different from a token that fails validation. If validation fails, or several attachments could be the token, verification stops rather than trying another source.

### Flow 2: Can the certificate issuer supply the ID?

If there is no token, or an accepted token contains no personal ID, the service sends a signed **Online Certificate Status Protocol (OCSP)** request to the issuer named in the signing certificate. For example, a request about a Buypass certificate goes to Buypass. The request identifies the certificate by issuer and serial number; it does not include the XML. For a personal certificate, it also asks for the holder's personal ID.

```mermaid
flowchart LR
    cert["Identify signing certificate"] --> send["Send signed OCSP request to its issuer"]
    send -->|Lookup fails| fail["400: reject message"]
    send -->|Reply received| check{"Signed reply valid and matched to request?"}
    check -->|No| fail
    check -->|Yes| id{"Personal ID in reply?"}
    id -->|Yes| ok["200: return ID from issuer"]
    id -->|No: personal certificate| fail
    id -->|No: business certificate| org["200: accept without a personal ID"]
```

### Cryptographic terms at a glance

| Term | Meaning here |
|---|---|
| Key pair and signature | The private key signs; the public key lets a receiver check that the signed content hasn't changed. |
| Certificate and chain of trust | A certificate binds a public key to an identity. Following the chain to a trusted CA lets the service decide whether to trust that binding. |
| Keystore / truststore | The keystore supplies keys used to sign. The truststore supplies certificates used to establish trust. |
| CRL / OCSP | A certificate revocation list (CRL) lists certificates revoked by an issuer. OCSP queries an issuer about one certificate and, in this service's fallback flow, can also supply a personal ID. |
| JWKS | HelseID publishes its token-signing public keys as a JSON Web Key Set. These are separate from the key used to verify the XML signature. |

## Understanding the test setup

The [test harness](src/test/kotlin/no/nav/helsemelding/payloadsigning/verify/testutils/PayloadTestBase.kt) uses two checked-in PKCS#12 (`.p12`) stores and signs a sample XML document with the test partner's key. Only the harness configures an OCSP URL for the NAV test CA. It exercises the real issuer lookup but intercepts the request and signs the reply locally; no OCSP server is needed. The XML signature and certificate chain checks are real, OAuth uses a local mock server, and the CRL check is stubbed.

| Fixture | What to look for |
|---|---|
| `test_keystore2026.p12` | `samhandler-2024` signs partner messages; `nav_virksomhet` is the NAV business signing key. `navtest-ca` is a `PrivateKeyEntry` so the test can sign OCSP replies. |
| `test_truststore2026.p12` | `navtest-ca` is a `trustedCertEntry`: its public certificate establishes trust. This fixture also contains a partner key entry; not every entry is a trusted CA. |

### Inspect the stores

An *alias* is the name of an entry. From the repository root, use the JDK's `keytool` to list aliases and inspect certificates. These are read-only commands; they prompt for the test-store password (the `-deststorepass` value in the [fixture generator](src/test/resources/keystore/genTestSamhandlerCert.sh)) and do not print private keys.

```powershell
$stores = '.\src\test\resources\keystore'
keytool -list -storetype PKCS12 -keystore "$stores\test_keystore2026.p12"
keytool -list -v -storetype PKCS12 -keystore "$stores\test_keystore2026.p12" -alias samhandler-2024
keytool -list -v -storetype PKCS12 -keystore "$stores\test_truststore2026.p12"
```

Compare the partner certificate's **Issuer** with the test CA's **Owner** (subject) in the truststore. Check **Valid from** and its end date to distinguish an expired fixture from an untrusted issuer.

### Regenerate only when the fixtures change

[`genTestSamhandlerCert.sh`](src/test/resources/keystore/genTestSamhandlerCert.sh) uses OpenSSL to create the test CA and issue the partner and NAV business certificates with the policies in [`opensslExtensions.cnf`](src/test/resources/keystore/opensslExtensions.cnf). It uses `keytool` to populate both stores. For certificate changes, edit the generator rather than the binaries. Regeneration produces new keys and certificates: keep intermediate private keys out of version control and update the certificate pinned in [`KeyStoreManagerTest`](src/test/kotlin/no/nav/helsemelding/payloadsigning/keystore/KeyStoreManagerTest.kt). Running the tests does not require regenerating the fixtures.

## Configuration and diagnostics

| Concern | Where to look |
|---|---|
| Outgoing signing key | `KEYSTORE_FILE_SIGN`, `KEYSTORE_PWD` and `NAV_CERTIFICATE_ALIAS` in [application.conf](src/main/resources/application.conf). Deployed signing material comes from Kubernetes Secrets, not the test fixtures. |
| Incoming certificate trust | `NAV_TRUSTSTORE_PATH` and `NAV_TRUSTSTORE_PASSWORD` select the verification truststore. At startup, [App.kt](src/main/kotlin/no/nav/helsemelding/payloadsigning/App.kt) supplies the CRL and OCSP services with issuer addresses from the same `certificateAuthorities` in [application.conf](src/main/resources/application.conf). |
| Business certificate classification | [application.conf](src/main/resources/application.conf) defaults `certificateMetadata.businessCertificatePolicyOids` to the Buypass and Commfides test OIDs. Set `CERT_POLICY_OIDS` to a comma-separated list of plain dotted OIDs to **replace** those defaults. A certificate is treated as a business certificate only if it has a listed policy without qualifiers. The NavTest OID is supplied only by test fixtures. |
| SEID version | `certificateMetadata.seid2OrganizationIdentifierOid` in [application.conf](src/main/resources/application.conf) selects the issuer DN attribute to check, in RFC 1779 form (`OID.2.5.4.97` by default). A value starting with `NTRNO` (case-insensitive) indicates SEID 2.0; otherwise the certificate is reported as SEID 1.0. |
| Organization number | `certificateMetadata.organizationNumberDnSearchOrder` in [application.conf](src/main/resources/application.conf) lists the **subject** DN attributes to inspect on a business certificate, highest priority first. Names and numeric OIDs are equivalent: `serialnumber`, `2.5.4.5`, and `OID.2.5.4.5` select the same attribute. If both a serial number and an organization identifier contain valid numbers, the default order prefers the serial number. |
| HelseID | [Local](src/main/resources/application_local.conf) and [dev](src/main/resources/application_dev.conf) settings define OpenID discovery, fallback issuer and JWKS URLs, allowed clock skew, and the allowed gap between token issuance and message generation. If the token includes `auth_time`, verification reads it as seconds since the Unix epoch; a message may precede authentication by at most the configured clock skew. |

`GET /internal/helseid` returns `200 OK` when HelseID signing keys can be retrieved and `500 Internal Server Error` if the check fails. It does **not** verify a message or check CRL/OCSP availability. Application readiness and liveness are separate endpoints: `/internal/health/readiness` and `/internal/health/liveness`.

## Code and modules

| Start here | Responsibility |
|---|---|
| [ProcessingService](src/main/kotlin/no/nav/helsemelding/payloadsigning/service/ProcessingService.kt) | Handles the incoming and outgoing paths called by the [HTTP routes](src/main/kotlin/no/nav/helsemelding/payloadsigning/plugin/Routes.kt). |
| [SigningService](src/main/kotlin/no/nav/helsemelding/payloadsigning/service/SigningService.kt) and [KeyStoreManager](src/main/kotlin/no/nav/helsemelding/payloadsigning/keystore/KeyStoreManager.kt) | Sign outgoing XML and load the keys and certificates. |
| [VerifySignatureService](src/main/kotlin/no/nav/helsemelding/payloadsigning/service/VerifySignatureService.kt) and [NinResolver](src/main/kotlin/no/nav/helsemelding/payloadsigning/verify/helseid/NinResolver.kt) | Verify incoming signatures and resolve the personal ID via [HelseID](src/main/kotlin/no/nav/helsemelding/payloadsigning/verify/helseid/HelseIdTokenValidator.kt) or [OCSP](src/main/kotlin/no/nav/helsemelding/payloadsigning/verify/ocspstatus/OcspStatusService.kt). |
| [payload-signing-model](payload-signing-model/README.md) | Request and signing-response models shared by the client and server. |
| [payload-signing-client](payload-signing-client/README.md) | Reusable Kotlin HTTP client for `POST /payload`. |
