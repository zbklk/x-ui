#!/bin/bash
set -euo pipefail
tls=/var/lib/personal-panel-tls
if [[ -e "$tls/.key.pem.new" || -e "$tls/.fullchain.pem.new" ]]; then
  # A partial or mismatched pair must not overwrite a working installation.
  python3 - "$tls/.fullchain.pem.new" "$tls/.key.pem.new" <<'PY'
import ssl, sys
try:
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(sys.argv[1], sys.argv[2], password=b"")
except OSError:
    sys.exit("ACME certificate/key validation failed")
PY
  openssl x509 -in "$tls/.fullchain.pem.new" -checkend 0 -noout
  chmod 640 "$tls/.key.pem.new" "$tls/.fullchain.pem.new"
  mv -f "$tls/.key.pem.new" "$tls/key.pem"
  mv -f "$tls/.fullchain.pem.new" "$tls/fullchain.pem"
fi
chmod 640 "$tls/key.pem" "$tls/fullchain.pem"
# The root-owned path unit validates the pair before reloading services.
printf '%s\n' "$(date +%s%N)" > "$tls/reload.trigger"
