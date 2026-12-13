#!/usr/bin/env bash
set -euo pipefail

export MSYS_NO_PATHCONV=1

PASSADOS=0
FALHAS=0

ok() {
    echo "OK     — $1"
    PASSADOS=$((PASSADOS + 1))
}

falhou() {
    echo "FALHOU — $1"
    FALHAS=$((FALHAS + 1))
}

executar_teste() {
    local desc="$1"
    shift
    if "$@" >/tmp/mensageiro_test_out.txt 2>&1; then
        ok "$desc"
    else
        falhou "$desc"
        sed 's/^/         /' /tmp/mensageiro_test_out.txt
    fi
}

echo "=================================================================="
echo "  TESTES AUTOMATIZADOS — MENSAGEIRO SEGURO (REDE CERRADO SAÚDE)"
echo "=================================================================="

# 0. Limpa volumes/estado para recriar AC e dados do zero
docker compose exec -T ac sh -c 'rm -rf /ac/dados/* /pki/* /proxy_certs/* && mkdir -p /pki/csrs /pki/certs' >/dev/null
docker compose exec -T servidor sh -c 'rm -f /dados/mensageiro.db && python -c "import app; app.init_db()"' >/dev/null
docker compose exec -T cliente sh -c 'rm -rf /dados/alice/* /dados/bruno/* /dados/eva/*' >/dev/null

# 1. Etapa 1 — Contêineres em execução e isolamento do servidor
executar_teste "Etapa 1: 4 serviços em execução no Docker Compose" \
    bash -c '[ "$(docker compose ps --status running --services | wc -l)" -eq 4 ]'

executar_teste "Etapa 1: servidor responde na rede interna (recusando acesso sem mTLS)" \
    bash -c 'code=$(docker compose exec -T cliente curl -s -o /dev/null -w "%{http_code}" http://servidor:5000/status); [ "$code" = "403" ]'

# 2. Etapa 2 — PKI (AC Raiz, AC Intermediária, Servidor e validações de CSR)
executar_teste "Etapa 2: criação da AC Raiz (ECDSA P-384)" \
    docker compose exec -T ac criar_raiz

executar_teste "Etapa 2: criação da AC Intermediária (ECDSA P-256, pathlen:0)" \
    docker compose exec -T ac criar_intermediaria

executar_teste "Etapa 2: emissão do certificado do servidor (SAN DNS:mensageiro.lab)" \
    docker compose exec -T ac emitir_servidor

executar_teste "Etapa 2: openssl verify aprova certificado do servidor" \
    docker compose exec -T ac openssl verify -CAfile /pki/raiz.pem -untrusted /pki/intermediaria.pem /pki/certs/servidor.pem

executar_teste "Etapa 2: script emitir recusa CSR adulterado (prova de posse)" \
    docker compose exec -T ac bash -c '
        cp /pki/csrs/servidor.csr /tmp/csr_adulterado.csr
        sed -i "s/A/B/g" /tmp/csr_adulterado.csr
        ! emitir usuario /tmp/csr_adulterado.csr /tmp/nao_deve_existir.pem
    '

executar_teste "Etapa 2: script emitir recusa CSR solicitando CA:TRUE" \
    docker compose exec -T ac bash -c '
        openssl ecparam -name prime256v1 -genkey -noout -out /tmp/ca_req.key
        openssl req -new -key /tmp/ca_req.key -subj "/CN=invasor" -addext "basicConstraints=critical,CA:TRUE" -out /tmp/ca_req.csr
        ! emitir usuario /tmp/ca_req.csr /tmp/nao_deve_existir.pem
        rm -f /tmp/ca_req.key /tmp/ca_req.csr
    '

sleep 2

# 3. Etapa 4 — Registro de Alice, Bruno e Eva + emissão de certificados + publicação
for USUARIO in alice bruno eva; do
    executar_teste "Etapa 4: registro de ${USUARIO} (3 pares de chaves + cofre scrypt/AES-GCM + CSR)" \
        docker compose exec -T cliente python mensageiro.py registrar "$USUARIO"

    executar_teste "Etapa 2: emissão do certificado de ${USUARIO} pela AC Intermediária" \
        docker compose exec -T ac emitir usuario "/pki/csrs/${USUARIO}.csr" "/pki/certs/${USUARIO}.pem"

    executar_teste "Etapa 2: openssl verify aprova certificado de ${USUARIO}" \
        docker compose exec -T ac openssl verify -CAfile /pki/raiz.pem -untrusted /pki/intermediaria.pem "/pki/certs/${USUARIO}.pem"

    executar_teste "Etapa 4: publicação do pacote de chaves assinado de ${USUARIO}" \
        docker compose exec -T cliente python mensageiro.py publicar "$USUARIO"
done

executar_teste "Etapa 4: arquivo de chaves cifrado não contém trechos legíveis" \
    docker compose exec -T cliente bash -c '! grep -qE "BEGIN PRIVATE KEY|ed25519|x25519" /dados/alice/chaves.enc'

executar_teste "Etapa 4: senha incorreta é recusada com mensagem clara" \
    docker compose exec -T cliente bash -c '! python mensageiro.py listar --usuario alice --senha SenhaErrada'

# 4. Etapa 3 — Verificação HTTPS TLS 1.3 + mTLS no proxy
executar_teste "Etapa 3: TLS 1.3 ativo em mensageiro.lab:8443" \
    docker compose exec -T cliente bash -c '
        out=$(echo | openssl s_client -connect mensageiro.lab:8443 -CAfile /pki/raiz.pem 2>/dev/null || true)
        echo "$out" | grep -q "TLSv1.3"
    '

executar_teste "Etapa 3: diretório de chaves acessível via mTLS autenticado" \
    docker compose exec -T cliente python mensageiro.py listar --usuario alice

# 5. Etapas 5 e 6 — Troca de mensagens E2EE nos dois sentidos
executar_teste "Etapa 5: Alice envia mensagem cifrada e assinada para Bruno" \
    docker compose exec -T cliente python mensageiro.py enviar bruno "Laudo do paciente 1042: exame normal." --usuario alice

executar_teste "Etapa 5: servidor armazena apenas envelope cifrado (texto claro ausente)" \
    docker compose exec -T cliente bash -c '! grep -q "Laudo do paciente 1042" /srv_volume/mensageiro.db'

executar_teste "Etapa 6: Bruno recebe, valida (6 etapas) e decifra mensagem de Alice" \
    docker compose exec -T cliente bash -c 'python mensageiro.py receber --usuario bruno | grep -q "Laudo do paciente 1042: exame normal."'

executar_teste "Etapa 5: Bruno responde cifrado para Alice" \
    docker compose exec -T cliente python mensageiro.py enviar alice "Recebido, Dra. Alice. Laudo arquivado." --usuario bruno

executar_teste "Etapa 6: Alice recebe, valida e decifra resposta de Bruno" \
    docker compose exec -T cliente bash -c 'python mensageiro.py receber --usuario alice | grep -q "Recebido, Dra. Alice. Laudo arquivado."'

# 6. Etapa 7 — Cenários de ataque da Eva (9 cenários antes da revogação)
for CENARIO in sem-certificado ac-falsa publicar-como-bruno ler-servidor adulterar redirecionar repetir falsificar trocar-chave; do
    executar_teste "Etapa 7: ataque '${CENARIO}' bloqueado" \
        docker compose exec -T cliente python mensageiro.py atacar "$CENARIO"
done

# 7. Revogação do certificado de Eva e cenário 'revogado'
executar_teste "Etapa 2/7: revogação do certificado de Eva e atualização da LCR" \
    docker compose exec -T ac revogar eva

sleep 2

executar_teste "Etapa 7: ataque 'revogado' bloqueado pela LCR no proxy" \
    docker compose exec -T cliente python mensageiro.py atacar revogado

# 8. Etapa 8 — Testes unitários do módulo cripto.py (pytest)
executar_teste "Etapa 8: testes unitários pytest de cripto.py" \
    docker compose exec -T cliente pytest -q test_cripto.py

rm -f /tmp/mensageiro_test_out.txt

echo "=================================================================="
echo "  RESUMO: ${PASSADOS} aprovados | ${FALHAS} falharam"
echo "=================================================================="

if [ "$FALHAS" -gt 0 ]; then
    exit 1
fi
