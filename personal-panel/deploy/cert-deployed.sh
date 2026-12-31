#!/bin/bash
set -euo pipefail
tls=/var/lib/personal-panel-tls
if [[ -f "$tls/.key.pem.new" && -f "$tls/.fullchain.pem.new" ]]; then
  chmod 640 "$tls/.key.pem.new" "$tls/.fullchain.pem.new"
  mv -f "$tls/.key.pem.new" "$tls/key.pem"
  mv -f "$tls/.fullchain.pem.new" "$tls/fullchain.pem"
fi
chmod 640 "$tls/key.pem" "$tls/fullchain.pem"
# The root-owned path unit validates the pair before reloading services.
printf '%s\n' "$(date +%s%N)" > "$tls/reload.trigger"
