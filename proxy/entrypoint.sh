#!/bin/sh
set -eu

printf '%s\n' "${SENHA_SERVIDOR_TLS:-SenhaServidorTls#2026}" > /run/nginx_tls.pass
chmod 600 /run/nginx_tls.pass

CERT_CHAIN="/etc/nginx/certs/servidor-chain.pem"
CERT_KEY="/etc/nginx/certs/servidor.key"
CA_CHAIN="/etc/nginx/pki/ca-chain.pem"
CRL_FILE="/etc/nginx/pki/crl.pem"

certs_ready() {
    [ -s "$CERT_CHAIN" ] && [ -s "$CERT_KEY" ] && [ -s "$CA_CHAIN" ] && [ -s "$CRL_FILE" ]
}

fp() {
    sha256sum "$CERT_CHAIN" "$CERT_KEY" "$CA_CHAIN" "$CRL_FILE" 2>/dev/null | sha256sum | awk '{print $1}'
}

if certs_ready; then
    cp /etc/nginx/templates/nginx.conf /etc/nginx/nginx.conf
    LAST_FP="$(fp)"
    MODE="mtls"
else
    cp /etc/nginx/templates/nginx-standby.conf /etc/nginx/nginx.conf
    LAST_FP=""
    MODE="standby"
fi

(
    while true; do
        sleep 1
        if certs_ready; then
            CUR_FP="$(fp)"
            if [ "$MODE" != "mtls" ] || [ "$CUR_FP" != "$LAST_FP" ]; then
                cp /etc/nginx/templates/nginx.conf /etc/nginx/nginx.conf
                if nginx -t >/dev/null 2>&1; then
                    nginx -s reload >/dev/null 2>&1 || true
                    LAST_FP="$CUR_FP"
                    MODE="mtls"
                fi
            fi
        fi
    done
) &

exec nginx -g "daemon off;"