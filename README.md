# Mensageiro Seguro com Docker — Rede Cerrado Saúde

Protótipo de mensageiro corporativo com **cifragem de ponta a ponta (E2EE)**, **assinatura digital**, **autenticação mútua (mTLS com TLS 1.3)** e **Infraestrutura de Chaves Públicas (PKI) própria**, desenvolvido para a disciplina de *Criptografia Aplicada* (PUC Goiás — Escola Politécnica).

---

## 1. Arquitetura

```text
                rede interna Docker "mensageiro"
┌──────────────┐   TLS 1.3 + mTLS   ┌───────────┐    HTTP    ┌──────────────┐
│ cliente      │ ─────────────────▶ │ proxy     │ ─────────▶ │ servidor     │
│ (alice/bruno │ mensageiro.lab:8443│ (nginx)   │  interno   │ (Flask +     │
│  /eva)       │                    └───────────┘            │  SQLite)     │
└──────────────┘                          ▲                  └──────────────┘
       ▲                                  │ LCR (/pki/crl.pem)
       │ certificados públicos            │
┌──────────────┐ ─────────────────────────┘
│ ac           │
│ raiz + inter │
└──────────────┘
```

### Regras de isolamento respeitadas
- O serviço `servidor` **não expõe portas para o hospedeiro** (`expose: ["5000"]`); o único ponto de entrada é o `proxy` (`mensageiro.lab:8443`).
- A chave privada da **AC Raiz** (ECDSA P-384) é usada **apenas uma vez** para assinar a AC Intermediária (`CA:TRUE, pathlen:0`); toda emissão rotineira e revogação é feita pela AC Intermediária (ECDSA P-256).
- Nenhuma chave privada de usuário sai do volume dedicado do respectivo usuário (`dados_alice`, `dados_bruno`, `dados_eva`); somente o **CSR** é enviado à AC.
- Toda chave privada gravada em disco é protegida por senha (OpenSSL AES-256 na AC/servidor e `scrypt` + `AES-256-GCM` no cliente).
- O `servidor` armazena apenas dados públicos (diretório de pacotes de chaves) ou envelopes cifrados e assinados.

---

## 2. Como subir e testar o sistema

### 2.1 Configuração inicial (`.env`)
Copie o modelo `.env.example` para `.env` e informe sua **matrícula da PUC Goiás** (usada no CN da AC Raiz: `AC Raiz Mensageiro <MATRICULA>`):

```bash
cp .env.example .env
```

> **Atenção:** O arquivo `.env` está no `.gitignore` e nunca deve ser versionado no repositório.

### 2.2 Subir os contêineres
```bash
docker compose up -d --build
docker compose ps
```

### 2.3 Executar a suíte completa de testes automatizados (Etapa 8)
```bash
./testar.sh
```
*(No Windows, execute via Git Bash: `bash ./testar.sh`.)*

---

## 3. Execução manual (roteiro passo a passo)

```bash
# 1. Criar AC Raiz e AC Intermediária + certificado do servidor
docker compose exec ac criar_raiz
docker compose exec ac criar_intermediaria
docker compose exec ac emitir_servidor

# 2. Registrar usuários (gera 3 pares de chaves + cofre cifrado + CSR)
docker compose exec cliente python mensageiro.py registrar alice
docker compose exec cliente python mensageiro.py registrar bruno
docker compose exec cliente python mensageiro.py registrar eva

# 3. Emitir certificados de usuário pela AC Intermediária
docker compose exec ac emitir usuario /pki/csrs/alice.csr /pki/certs/alice.pem
docker compose exec ac emitir usuario /pki/csrs/bruno.csr /pki/certs/bruno.pem
docker compose exec ac emitir usuario /pki/csrs/eva.csr /pki/certs/eva.pem

# Verificar cadeia e extensões X.509
docker compose exec ac openssl verify -CAfile /pki/raiz.pem -untrusted /pki/intermediaria.pem /pki/certs/alice.pem
docker compose exec ac openssl x509 -in /pki/certs/alice.pem -noout -text

# 4. Publicar pacotes de chaves assinados no servidor via mTLS
docker compose exec cliente python mensageiro.py publicar alice
docker compose exec cliente python mensageiro.py publicar bruno
docker compose exec cliente python mensageiro.py publicar eva

# 5. Trocar mensagens cifradas de ponta a ponta
docker compose exec cliente python mensageiro.py enviar bruno "Laudo: exame normal." --usuario alice
docker compose exec cliente python mensageiro.py receber --usuario bruno
docker compose exec cliente python mensageiro.py enviar alice "Recebido!" --usuario bruno
docker compose exec cliente python mensageiro.py receber --usuario alice

# 6. Executar cenários de ataque da Eva
docker compose exec cliente python mensageiro.py atacar sem-certificado
docker compose exec cliente python mensageiro.py atacar ac-falsa
docker compose exec cliente python mensageiro.py atacar publicar-como-bruno
docker compose exec cliente python mensageiro.py atacar ler-servidor
docker compose exec cliente python mensageiro.py atacar adulterar
docker compose exec cliente python mensageiro.py atacar redirecionar
docker compose exec cliente python mensageiro.py atacar repetir
docker compose exec cliente python mensageiro.py atacar falsificar
docker compose exec cliente python mensageiro.py atacar trocar-chave

# 7. Revogar certificado de Eva e testar bloqueio pela LCR
docker compose exec ac revogar eva
docker compose exec cliente python mensageiro.py atacar revogado
```

---

## 4. Justificativas das decisões criptográficas (Etapa 5)

### 4.1 Por que a chave X25519 é efêmera, e não a mesma em todas as mensagens?
Cada mensagem gera um novo par X25519 efêmero cuja chave privada é descartada imediatamente após o cálculo do segredo compartilhado. Isso garante **isolamento por mensagem** (e sigilo futuro por mensagem): o vazamento da chave simétrica de uma mensagem não compromete nenhuma outra mensagem, e duas mensagens idênticas produzem envelopes completamente diferentes.

### 4.2 Por que o cabeçalho entra como AAD, e não é cifrado?
O servidor (não confiável para o conteúdo) precisa ler campos de roteamento do cabeçalho (`de`, `para`, `id`), e o destinatário precisa ler `efemera_pub` e `sal` **antes** de derivar a chave AES-256 para decifrar. Incluir o cabeçalho serializado de forma canônica como **AAD (Additional Authenticated Data)** no AES-256-GCM autentica todos esses campos sem cifrá-los: qualquer alteração em remetente, destinatário, carimbo de tempo, ID, sal ou chave efêmera invalida a etiqueta GCM (além da assinatura Ed25519).

### 4.3 Por que se assina o texto cifrado, e não o texto claro?
Adota-se o padrão **Encrypt-then-Sign** (`Ed25519(cabecalho || nonce || cifrado)`):
1. Permite **verificar a autenticidade e integridade antes de decifrar** (Etapa 6, verificação 3 antes da 6), evitando desperdiçar processamento com envelopes forjados e impedindo **oráculos de decifragem**.
2. Garante não-maleabilidade do texto cifrado e do nonce transmitidos.

### 4.4 Por que o remetente e o destinatário entram no `info` da HKDF?
Incluir `mensageiro-v1|<remetente>|<destinatario>` no parâmetro `info` da HKDF-SHA256 realiza **separação de domínio** (*domain separation*) e vincula criptograficamente a chave simétrica derivada à versão do protocolo e às identidades exatas de remetente e destinatário, impedindo recontextualização ou redirecionamento entre pares diferentes.

---

## 5. Limitações conhecidas (Metadados)

A arquitetura protege integralmente o **sigilo**, a **integridade** e a **autenticidade** do conteúdo das mensagens contra um provedor de nuvem ou equipe de TI comprometidos. Contudo, os **metadados da comunicação** — quem fala com quem (`de`/`para`), horários aproximados e tamanho dos envelopes cifrados — **continuam visíveis para o proxy e o servidor**, pois são necessários para roteamento e entrega.

Ocultar metadados exigiria técnicas adicionais fora do escopo deste projeto, como *Sealed Sender*, redes de mistura (*mixnets*), tráfego de cobertura (*dummy traffic*) e preenchimento de tamanho fixo (*padding*).
