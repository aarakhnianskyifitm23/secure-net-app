#!/usr/bin/env bash
# Генерація власного CA і серверного сертифіката (SAN: localhost, 127.0.0.1 + додаткові IP/імена з аргументів).
# Використання: ./gencerts.sh [IP_або_ім'я ...]
set -euo pipefail
OUT="$(cd "$(dirname "$0")/.." && pwd)/certs"
mkdir -p "$OUT"
cd "$OUT"

SAN="DNS:localhost,IP:127.0.0.1"
for extra in "$@"; do
  if [[ "$extra" =~ ^[0-9.]+$ ]]; then SAN="$SAN,IP:$extra"; else SAN="$SAN,DNS:$extra"; fi
done

# 1) Кореневий сертифікат CA (10 років)
openssl genrsa -out ca.key 4096 2>/dev/null
openssl req -x509 -new -key ca.key -sha256 -days 3650 -out ca.crt \
  -subj "/C=UA/O=SecureNetApp Lab/CN=SecureNetApp Lab CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash"

# 2) Ключ і запит сервера
openssl genrsa -out server.key 2048 2>/dev/null
openssl req -new -key server.key -out server.csr -subj "/C=UA/O=SecureNetApp Lab/CN=localhost"

# 3) Підпис сервера нашим CA (1 рік, SAN, serverAuth)
cat > server.ext <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=$SAN
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EXT
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 365 -sha256 -extfile server.ext 2>/dev/null

rm -f server.csr server.ext ca.srl
chmod 600 ca.key server.key
echo "Готово: $OUT"
echo "SAN: $SAN"
openssl verify -CAfile ca.crt server.crt
