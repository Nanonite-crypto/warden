#!/bin/sh
# Makes the certificates and lists of crates/warden-trust/tests/lists.
# OpenSSL 3. The keys are made here and are not kept.
set -eu
FROM=20261201000000Z      # the certificates' first day
LISTED=20261202000000Z    # the lists' day
UNTIL=21261201000000Z     # a hundred years on

authority() { # folder, name, first serial number
    mkdir -p "$1/new"
    : > "$1/index.txt"
    echo "$3" > "$1/serial"
    echo 01 > "$1/crlnumber"
    sed -e "s|@DIR@|$1|" -e "s|@NAME@|$2|" lists.cnf > "$1/ca.cnf"
    openssl genrsa -out "$1/ca.key" 2048 2>/dev/null
    openssl req -new -config "$1/ca.cnf" -key "$1/ca.key" -out "$1/ca.csr"
    openssl ca -batch -selfsign -config "$1/ca.cnf" -keyfile "$1/ca.key" -in "$1/ca.csr" \
        -startdate "$FROM" -enddate "$UNTIL" -extensions v3_ca -notext -out "$1/ca.pem" 2>/dev/null
    openssl x509 -in "$1/ca.pem" -outform DER -out "$1/ca.cer"
}

list() { # folder, section, file, [last update], [next update]
    openssl ca -batch -config "$1/ca.cnf" -keyfile "$1/ca.key" -cert "$1/ca.pem" -gencrl \
        -crlexts "$2" -crl_lastupdate "${4:-$LISTED}" -crl_nextupdate "${5:-$UNTIL}" -out "$1/list.pem" 2>/dev/null
    openssl crl -in "$1/list.pem" -outform DER -out "out/$3"
}

mkdir -p out
authority a "Warden Test Lists Root" 1000
authority b "Warden Test Lists Root" 2000          # the same name, another key
authority c "Warden Test Other Authority" 3000     # another name

# The certificate that the lists are about, under the first authority.
openssl genrsa -out signer.key 2048 2>/dev/null
openssl req -new -key signer.key -subj "/CN=Warden Test Lists Signer/O=Warden Test" -out signer.csr
openssl ca -batch -config a/ca.cnf -keyfile a/ca.key -cert a/ca.pem -in signer.csr \
    -startdate "$FROM" -enddate "$UNTIL" -extensions v3_leaf -notext -out signer.pem 2>/dev/null
openssl x509 -in signer.pem -outform DER -out out/signer.cer
cp a/ca.cer out/root.cer
cp b/ca.cer out/other-root.cer
cp c/ca.cer out/other-authority.cer

# Lists that do not name the certificate.
list a plain            full.crl
list a idp_ca_only      ca-only.crl
list a idp_user_only    user-only.crl
list a idp_same_point   same-point.crl
list a idp_other_point  other-point.crl
list a idp_some_reasons some-reasons.crl
list a idp_indirect     indirect.crl
list a delta            delta.crl
list a unknown_critical unknown-critical.crl
list a unknown_plain    unknown-plain.crl
list a plain            expired.crl 20261202000000Z 20261210000000Z
list a plain            early.crl   21200101000000Z "$UNTIL"
list b plain            other-key.crl
list c plain            other-authority.crl

# And lists that name it: revoked on the certificates' first day.
openssl ca -batch -config a/ca.cnf -keyfile a/ca.key -cert a/ca.pem -revoke signer.pem 2>/dev/null
sed -i -E "s/^R\t([0-9Z]+)\t[0-9]+Z/R\t\1\t261201120000Z/" a/index.txt
list a plain            names-it.crl
list a idp_ca_only      names-it-ca-only.crl
list a delta            names-it-delta.crl
list a plain            names-it-expired.crl 20261202000000Z 20261210000000Z
