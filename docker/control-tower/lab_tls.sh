#!/bin/sh
# Issues local lab TLS material for docker-compose.control-tower.yml.
#
# Run it once with OpenSSL 3 and an empty output directory as the only
# argument. It creates a one-off lab certificate authority whose name
# constraints allow only localhost, 127.0.0.1 and the private service name
# "backend", issues the two server certificates, then deletes the authority's
# private key. Nothing is added to any trust store. Re-issuing means a new
# empty directory and a new authority.
#
# Output: lab-ca.crt, edge.crt and backend.crt (public) and edge_tls_key and
# backend_tls_key (private keys, mode 0600; move them to the secrets
# directory). Run as root, the script gives backend_tls_key to UID 10001.
set -eu

out="${1:?usage: lab_tls.sh OUTPUT_DIRECTORY}"
umask 077
if [ -e "$out/lab-ca.crt" ] || [ -e "$out/edge_tls_key" ] || [ -e "$out/backend_tls_key" ]; then
    echo "lab_tls.sh: refusing to replace existing TLS material in $out" >&2
    exit 1
fi
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

openssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 -days 90 \
    -subj "/CN=OpenAssetWatch local lab CA" \
    -keyout "$work/lab-ca.key" -out "$work/lab-ca.crt" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "nameConstraints=critical,permitted;DNS:localhost,permitted;DNS:backend,permitted;IP:127.0.0.1/255.255.255.255"

issue() {
    name="$1"; common_name="$2"; alt_names="$3"
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 \
        -subj "/CN=$common_name" -keyout "$work/$name.key" -out "$work/$name.csr"
    printf '%s\n' "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
        "extendedKeyUsage=serverAuth" "$alt_names" > "$work/$name.ext"
    openssl x509 -req -sha256 -days 30 -in "$work/$name.csr" -CA "$work/lab-ca.crt" \
        -CAkey "$work/lab-ca.key" -CAcreateserial -extfile "$work/$name.ext" -out "$work/$name.crt"
    openssl verify -CAfile "$work/lab-ca.crt" "$work/$name.crt" >/dev/null
}

issue edge localhost "subjectAltName=DNS:localhost,IP:127.0.0.1"
issue backend backend "subjectAltName=DNS:backend"
rm -f "$work/lab-ca.key"

mkdir -p "$out"
cp "$work/lab-ca.crt" "$work/edge.crt" "$work/backend.crt" "$out/"
cp "$work/edge.key" "$out/edge_tls_key"
cp "$work/backend.key" "$out/backend_tls_key"
chmod 0644 "$out/lab-ca.crt" "$out/edge.crt" "$out/backend.crt"
# The backend image runs as UID 10001; the entry point (nginx) reads its key as root.
if [ "$(id -u)" = 0 ]; then
    chown 10001 "$out/backend_tls_key"
else
    echo "lab_tls.sh: make backend_tls_key readable by UID 10001 before starting the backend" >&2
fi
openssl x509 -in "$out/lab-ca.crt" -noout -fingerprint -sha256
