#!/bin/sh
# Creates the realm on every start, so nothing outlives the container.
set -eu
: "${LAB_PASSWORD:?set LAB_PASSWORD to the password the test accounts get}"
kdb5_util create -s -r EXAMPLE.TEST -P "$(head -c 24 /dev/urandom | base64)" >/dev/null 2>&1
kadmin.local -q "addprinc -pw $LAB_PASSWORD +requires_preauth monitor" >/dev/null
kadmin.local -q "addprinc -pw $LAB_PASSWORD -requires_preauth nopreauth" >/dev/null
# Only the first service's key goes into the endpoint's keytab. A ticket for the second one
# is what a client gets when the SPN is registered on another account.
kadmin.local -q "addprinc -randkey HTTP/wsman.example.test" >/dev/null
kadmin.local -q "addprinc -randkey HTTP/other.example.test" >/dev/null
kadmin.local -q "ktadd -k /lab/http.keytab HTTP/wsman.example.test" >/dev/null
krb5kdc
echo "realm EXAMPLE.TEST ready"
KRB5_KTNAME=/lab/http.keytab exec python3 /lab/wsman.py
