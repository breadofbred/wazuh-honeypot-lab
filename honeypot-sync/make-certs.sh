#!/bin/bash
# Makes the private certificates Wazuh's three parts use to trust each other.
set -euo pipefail
cd /certs
[ -f root-ca.pem ] && { echo "Certificates already there."; exit 0; }
S="/OU=Wazuh/O=Wazuh/L=California"
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "$S" -keyout root-ca.key -out ca.tmp 2>/dev/null
for n in wazuh.indexer wazuh.manager wazuh.dashboard admin; do
  openssl req -newkey rsa:2048 -nodes -subj "/C=US/L=California/O=Wazuh/OU=Wazuh/CN=$n" -keyout "$n-key.pem" -out "$n.csr" 2>/dev/null
  openssl x509 -req -in "$n.csr" -CA ca.tmp -CAkey root-ca.key -CAcreateserial -days 3650 -out "$n.pem" \
    -extfile <(printf 'subjectAltName=DNS:%s\nbasicConstraints=CA:FALSE\n' "$n") 2>/dev/null
  rm "$n.csr"
done
cp ca.tmp root-ca-manager.pem
chmod 644 ./*.pem
rm -f ca.tmp.srl ca.srl root-ca.key
mv ca.tmp root-ca.pem
echo "Certificates made."
