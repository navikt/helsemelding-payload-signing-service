# This script generates the test keystore and truststore. Edit the script rather than modifying the stores directly.
# Generate a test certificate authority (CA) representing a provider such as Buypass or Commfides.
openssl genrsa -passout pass:1234 -aes256 -out NavTest-RootCA.key 4096
openssl req -passin pass:1234 -x509 -new -nodes -key NavTest-RootCA.key -sha256 -days 9999 -out NavTest-RootCA.crt -subj '/CN=NavTest Certificate Authority/C=NO/ST=OSLO/L=OSLO/O=NavTest Certificate Authority' -config opensslExtensions.cnf -extensions extensions #-addext "certificatePolicies=2.5.29.32"
#openssl x509 -in NavTest-RootCA.crt -out NavTest-RootCA.pem -outform PEM

# Generate the partner key and certificate signing request.
openssl req -new -newkey rsa:4096 -nodes -keyout samhandler.key -out samhandler.csr -subj '/CN=EXTERN_SAMHANDLER_AS/C=NO/ST=OSLO/L=OSLO/O=EXTERN_SAMHANDLER_AS'
openssl x509 -req -sha256 -days 365 -in samhandler.csr -signkey samhandler.key -out samhandler.pem

# Sign the partner certificate using the test CA and the configured extensions.
openssl x509 -passin pass:1234 -req -in samhandler.csr -CA NavTest-RootCA.crt -CAkey NavTest-RootCA.key -CAcreateserial -out samhandlerRequest_CA-SIGNED.crt -days 730 -sha256 -extensions extensions -extfile opensslExtensions.cnf

# Generate the key and certificate signing request for the NAV test business certificate.
openssl req -new -newkey rsa:4096 -nodes -keyout nav_virksomhet.key -out nav_virksomhet.csr -subj '/CN=TEST ARBEID OG VELFERDSETATEN/C=NO/ST=OSLO/L=OSLO/O=TEST ARBEIDS OG VELFERDSETATEN'
openssl x509 -req -sha256 -days 365 -in nav_virksomhet.csr -signkey nav_virksomhet.key -out nav_virksomhet.pem

# Sign the NAV test business certificate using the test CA.
openssl x509 -passin pass:1234 -req -in nav_virksomhet.csr -CA NavTest-RootCA.crt -CAkey NavTest-RootCA.key -CAcreateserial -out nav_virksomhet_CA-SIGNED.crt -days 730 -sha256 -extensions extensions -extfile opensslExtensions.cnf

## Export the root CA to PKCS#12
openssl pkcs12 -password pass:1234 -passin pass:1234 -export -in NavTest-RootCA.crt -inkey NavTest-RootCA.key \
               -out NavTest-RootCA.p12 -name navtest-ca \
               -CAfile NavTest-RootCA.crt -caname NavTest-RootCA

echo "Export the partner certificate and private key to PKCS#12"
# Export the partner certificate and private key to PKCS#12
openssl pkcs12 -export -in samhandlerRequest_CA-SIGNED.crt -inkey samhandler.key \
               -out samhandler.p12 -name samhandler-2024 -password pass:1234 \
               -CAfile NavTest-RootCA.crt -caname NavTest-RootCA

echo "Export the NAV test business certificate to PKCS#12"
# Export the NAV test business certificate to PKCS#12
openssl pkcs12 -export -in nav_virksomhet_CA-SIGNED.crt -inkey nav_virksomhet.key \
               -out nav_virksomhet.p12 -name nav_virksomhet -password pass:1234 \
               -CAfile NavTest-RootCA.crt -caname NavTest-RootCA

# Import the partner PKCS#12 file into the keystore so tests can sign messages. This setup is for testing only.
keytool -importkeystore -noprompt \
        -deststorepass 123456789 -destkeypass 123456789 -destkeystore test_keystore2026.p12 \
        -srckeystore samhandler.p12 -srcstoretype PKCS12 -srcstorepass 1234 \
        -alias samhandler-2024

# Import the partner PKCS#12 file into the truststore
keytool -importkeystore -noprompt \
        -deststorepass 123456789 -destkeypass 123456789 -destkeystore test_truststore2026.p12 \
        -srckeystore samhandler.p12 -srcstoretype PKCS12 -srcstorepass 1234 \
        -alias samhandler-2024

# Import the NAV business PKCS#12 file into the keystore.
keytool -importkeystore -noprompt \
        -deststorepass 123456789 -destkeypass 123456789 -destkeystore test_keystore2026.p12 \
        -srckeystore nav_virksomhet.p12 -srcstoretype PKCS12 -srcstorepass 1234 \
        -alias nav_virksomhet

## Import the test CA into the keystore so tests can sign messages. This setup is for testing only.
keytool -delete -alias navtest-ca -keystore test_keystore2026.p12 -deststorepass 123456789
echo "Adding RootCA to keystore"
keytool -importkeystore -noprompt -srckeystore NavTest-RootCA.p12 \
        -deststorepass 123456789 -destkeypass 123456789 -destkeystore test_keystore2026.p12 \
        -srcstoretype PKCS12 -srcstorepass 1234 \
        -alias navtest-ca

# Add the CA to the truststore.
keytool -delete -alias navtest-ca -keystore test_truststore2026.p12 -deststorepass 123456789
echo "Adding RootCA to truststore"
keytool -importcert -noprompt -file NavTest-RootCA.crt \
        -deststorepass 123456789 -destkeypass 123456789 -destkeystore test_truststore2026.p12 \
        -alias navtest-ca