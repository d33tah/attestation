#!/usr/bin/env bash

# Confirms that a key on github.com/d33tah was generated on a YubiKey (PIV attestation).
#
# Expects in the current directory:
#   attest.pem            ykman piv keys attest 9a attest.pem
#   intermediate.pem      ykman piv certificates export f9 intermediate.pem
#   yubico-piv-ca-1.pem   https://developers.yubico.com/PKI/yubico-piv-ca-1.pem
# Any failed step aborts with a non-zero exit; "CONFIRMED" is printed only if all pass.

set -euo pipefail

# 1. Chain: Yubico root -> this YubiKey's intermediate (slot f9) -> attestation
openssl verify -CAfile yubico-piv-ca-1.pem -untrusted intermediate.pem attest.pem

# 2. The attested public key, converted to ssh format; $key is its base64 blob
sshpub=$(openssl x509 -in attest.pem -noout -pubkey | ssh-keygen -i -m PKCS8 -f /dev/stdin)
key=$(cut -d' ' -f2 <<<"$sshpub")

# 3. That exact key must be on the GitHub account
github_keys=$(curl -fsS https://github.com/d33tah.keys | cut -d' ' -f2)
grep -qxF "$key" <<<"$github_keys"

echo "CONFIRMED: github.com/d33tah has this key, attested as generated on a YubiKey:"
ssh-keygen -lf - <<<"$sshpub"

# 4. Details, for a human to read (not checked by this script):
#    subject = slot; .3.3 = firmware bytes; .3.7 = serial (DER integer);
#    .3.8 = PIN policy, touch policy (PIN: 01 never 02 once 03 always; touch: 01 never 02 always 03 cached)
openssl x509 -in attest.pem -noout -subject
openssl asn1parse -in attest.pem | grep -A1 '1\.3\.6\.1\.4\.1\.41482\.3\.[378]$' || true
