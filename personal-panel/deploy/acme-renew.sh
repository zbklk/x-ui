#!/bin/bash
set -euo pipefail
umask 027
: "${PANEL_DOMAIN:?Certificate domain missing}"
[[ "$PANEL_DOMAIN" =~ ^[a-zA-Z0-9.-]+$ ]] || exit 1
mode="${PANEL_ACME_MODE:-dns}"
provider="${PANEL_DNS_PROVIDER:-dns_cf}"
if [[ "$mode" == dns ]]; then
  [[ "$provider" =~ ^[a-z0-9_]+$ ]] || exit 1
  if [[ "$provider" == dns_cf ]]; then
    : "${CF_Token:?Token missing}"
    : "${CF_Zone_ID:?Zone ID missing}"
  fi
fi
acme=(/opt/personal-panel/acme/acme.sh --home /opt/personal-panel/acme
  --config-home /var/lib/personal-acme/config --cert-home /var/lib/personal-acme/certs
  --server letsencrypt)
domain_args=(-d "$PANEL_DOMAIN")
if [[ "${PANEL_CERT_WILDCARD:-0}" == 1 ]]; then
  domain_args+=(-d "*.$PANEL_DOMAIN")
fi
conf="/var/lib/personal-acme/certs/${PANEL_DOMAIN}_ecc/${PANEL_DOMAIN}.conf"
marker="/var/lib/personal-acme/${PANEL_DOMAIN}.installed"
if [[ ! -f "$conf" ]]; then
  if [[ "$mode" == standalone ]]; then
    "${acme[@]}" --issue --standalone "${domain_args[@]}" --keylength ec-256
  else
    "${acme[@]}" --issue --dns "$provider" "${domain_args[@]}" --keylength ec-256
  fi
elif [[ -f "$marker" ]]; then
  # acme.sh returns 2 when renewal is not yet due. This is a successful daily check.
  rc=0
  "${acme[@]}" --renew -d "$PANEL_DOMAIN" --ecc || rc=$?
  [[ $rc == 0 || $rc == 2 ]] || exit "$rc"
fi
if [[ ! -f "$marker" ]]; then
  "${acme[@]}" --install-cert -d "$PANEL_DOMAIN" --ecc \
    --key-file /var/lib/personal-panel-tls/.key.pem.new \
    --fullchain-file /var/lib/personal-panel-tls/.fullchain.pem.new \
    --reloadcmd /opt/personal-panel/deploy/cert-deployed.sh
  touch "$marker"
fi
