"""
Módulo criptográfico do Mensageiro Seguro (Rede Cerrado Saúde).

Utiliza exclusivamente primitivas consolidadas da biblioteca `cryptography`:
- Proteção em repouso: scrypt (n=2^15, r=8, p=1) + AES-256-GCM com AAD
- Identidade e vínculo: X.509 (ECDSA P-256) + cadeia até AC Raiz + LCR (CRL)
- Troca de chaves efêmera: X25519 + HKDF-SHA256
- Cifragem autenticada: AES-256-GCM com cabeçalho serializado em AAD
- Assinatura digital: Ed25519 (Encrypt-then-Sign)
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

PROTOCOLO_VERSAO = 1
PROTOCOLO_NOME = "mensageiro-v1"
COFRE_MAGIC = b"MSGC01"
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
JANELA_FUTURO = timedelta(minutes=5)
JANELA_PASSADO = timedelta(days=7)


class ErroCofre(Exception):
    """Erro genérico ao acessar cofre cifrado (sem revelar causa interna)."""


class ErroVerificacao(Exception):
    """Erro estruturado de verificação de pacote ou envelope."""

    def __init__(self, codigo: str, mensagem: str, detalhe: str = ""):
        super().__init__(mensagem)
        self.codigo = codigo
        self.mensagem = mensagem
        self.detalhe = detalhe or mensagem


def b64e(dados: bytes) -> str:
    return base64.b64encode(dados).decode("ascii")


def b64d(texto: str) -> bytes:
    return base64.b64decode(texto.encode("ascii"))


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# ---------------------------------------------------------------------------
# Etapa 4 — Geração de chaves, CSR e proteção em repouso (scrypt + AES-256-GCM)
# ---------------------------------------------------------------------------

def gerar_chaves_usuario() -> dict[str, str]:
    """Gera os três pares de chaves do usuário: P-256 (mTLS), Ed25519 e X25519."""
    cert_priv = ec.generate_private_key(ec.SECP256R1())
    ed_priv = Ed25519PrivateKey.generate()
    x_priv = X25519PrivateKey.generate()

    return {
        "cert_priv_pem": cert_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("ascii"),
        "ed25519_priv_b64": b64e(
            ed_priv.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            )
        ),
        "x25519_priv_b64": b64e(
            x_priv.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            )
        ),
    }


def carregar_objetos_chaves(chaves_dict: dict[str, str]):
    cert_priv = serialization.load_pem_private_key(
        chaves_dict["cert_priv_pem"].encode("ascii"), password=None
    )
    ed_priv = Ed25519PrivateKey.from_private_bytes(b64d(chaves_dict["ed25519_priv_b64"]))
    x_priv = X25519PrivateKey.from_private_bytes(b64d(chaves_dict["x25519_priv_b64"]))
    return cert_priv, ed_priv, x_priv


def gerar_csr(usuario: str, cert_priv: ec.EllipticCurvePrivateKey, dominio_email: str = "cerradosaude.lab") -> bytes:
    """Gera CSR X.509 com CN=<usuario> e SAN=email:<usuario>@cerradosaude.lab."""
    email = f"{usuario}@{dominio_email}"
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.COUNTRY_NAME, "BR"),
                    x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "GO"),
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Rede Cerrado Saude"),
                    x509.NameAttribute(NameOID.COMMON_NAME, usuario),
                ]
            )
        )
        .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(email)]), critical=False)
        .sign(cert_priv, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM)


def _derivar_chave_scrypt(senha: str, sal: bytes) -> bytes:
    return Scrypt(salt=sal, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(senha.encode("utf-8"))


def cifrar_cofre_bytes(dados: dict[str, Any], senha: str, aad_texto: str) -> bytes:
    sal = os.urandom(16)
    nonce = os.urandom(12)
    chave = _derivar_chave_scrypt(senha, sal)
    try:
        cifrado = AESGCM(chave).encrypt(nonce, canonical_json(dados), aad_texto.encode("utf-8"))
        return COFRE_MAGIC + sal + nonce + cifrado
    finally:
        del chave


def decifrar_cofre_bytes(blob: bytes, senha: str, aad_texto: str) -> dict[str, Any]:
    msg_erro = "Falha ao abrir o cofre de chaves (credenciais inválidas ou arquivo inacessível)."
    if not blob or len(blob) < len(COFRE_MAGIC) + 16 + 12 + 16 or blob[: len(COFRE_MAGIC)] != COFRE_MAGIC:
        raise ErroCofre(msg_erro)

    off = len(COFRE_MAGIC)
    sal, nonce, cifrado = blob[off : off + 16], blob[off + 16 : off + 28], blob[off + 28 :]
    chave = _derivar_chave_scrypt(senha, sal)
    try:
        plaintext = AESGCM(chave).decrypt(nonce, cifrado, aad_texto.encode("utf-8"))
        return json.loads(plaintext.decode("utf-8"))
    except (InvalidTag, ValueError, KeyError) as exc:
        raise ErroCofre(msg_erro) from exc
    finally:
        del chave


def salvar_cofre(caminho: str, dados: dict[str, Any], senha: str, aad_texto: str) -> None:
    os.makedirs(os.path.dirname(caminho), exist_ok=True)
    with open(caminho, "wb") as f:
        f.write(cifrar_cofre_bytes(dados, senha, aad_texto))
    os.chmod(caminho, 0o600)


def carregar_cofre(caminho: str, senha: str, aad_texto: str) -> dict[str, Any]:
    try:
        with open(caminho, "rb") as f:
            blob = f.read()
    except OSError as exc:
        raise ErroCofre("Falha ao abrir o cofre de chaves (credenciais inválidas ou arquivo inacessível).") from exc
    return decifrar_cofre_bytes(blob, senha, aad_texto)


# ---------------------------------------------------------------------------
# Pacote de chaves públicas, validação X.509 + LCR e impressão digital (TOFU)
# ---------------------------------------------------------------------------

def criar_pacote_chaves(usuario: str, cert_pem: str, cert_priv, ed_priv, x_priv) -> dict[str, Any]:
    ed_pub_b64 = b64e(ed_priv.public_key().public_bytes_raw())
    x_pub_b64 = b64e(x_priv.public_key().public_bytes_raw())

    msg_vinculo = f"vinculo-v1|{usuario}|{ed_pub_b64}|{x_pub_b64}".encode("utf-8")
    vinculo_cert = b64e(cert_priv.sign(msg_vinculo, ec.ECDSA(hashes.SHA256())))

    corpo = {
        "usuario": usuario,
        "ed25519_pub": ed_pub_b64,
        "x25519_pub": x_pub_b64,
        "certificado": cert_pem,
        "publicado_em": datetime.now(timezone.utc).isoformat(),
        "vinculo_cert": vinculo_cert,
    }
    assinatura_ed = b64e(ed_priv.sign(canonical_json(corpo)))
    return {**corpo, "assinatura_ed25519": assinatura_ed}


def impressao_digital_pacote(pacote: dict[str, Any]) -> str:
    h = hashlib.sha256()
    h.update(b64d(pacote["ed25519_pub"]))
    h.update(b64d(pacote["x25519_pub"]))
    cert = x509.load_pem_x509_certificate(pacote["certificado"].encode("ascii"))
    h.update(cert.public_bytes(serialization.Encoding.DER))
    return h.hexdigest()


def _carregar_crls_pem(crl_pem: bytes | str | None):
    if not crl_pem:
        return []
    texto = crl_pem.decode("ascii") if isinstance(crl_pem, bytes) else crl_pem
    blocos = re.findall(r"-----BEGIN X509 CRL-----.*?-----END X509 CRL-----", texto, flags=re.DOTALL)
    return [x509.load_pem_x509_crl(b.encode("ascii")) for b in blocos]


def validar_certificado_usuario(cert_pem, usuario_esperado, raiz_pem, intermediaria_pem, crl_pem=None, agora=None):
    agora = agora or datetime.now(timezone.utc)
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode("ascii"))
        raiz = x509.load_pem_x509_certificate(raiz_pem)
        inter = x509.load_pem_x509_certificate(intermediaria_pem)
    except Exception as exc:
        raise ErroVerificacao("certificado_invalido", "certificado inválido", str(exc)) from exc

    for nome, c in (("AC raiz", raiz), ("AC intermediária", inter), ("usuário", cert)):
        if not (c.not_valid_before_utc <= agora <= c.not_valid_after_utc):
            raise ErroVerificacao("certificado_expirado", f"certificado ({nome}) fora da validade")

    try:
        inter.verify_directly_issued_by(raiz)
        cert.verify_directly_issued_by(inter)
    except Exception as exc:
        raise ErroVerificacao("cadeia_invalida", "cadeia de certificado inválida", str(exc)) from exc

    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
            raise ErroVerificacao("certificado_invalido", "certificado sem clientAuth")
    except x509.ExtensionNotFound as exc:
        raise ErroVerificacao("certificado_invalido", "certificado sem ExtendedKeyUsage") from exc

    cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not cns or cns[0].value != usuario_esperado:
        raise ErroVerificacao("cn_invalido", f"CN não coincide com '{usuario_esperado}'")

    for crl in _carregar_crls_pem(crl_pem):
        emissor = inter.public_key() if crl.issuer == inter.subject else (raiz.public_key() if crl.issuer == raiz.subject else None)
        if emissor is not None and crl.is_signature_valid(emissor):
            if crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None:
                raise ErroVerificacao("certificado_revogado", f"certificado de '{usuario_esperado}' revogado (LCR)")
            if crl.get_revoked_certificate_by_serial_number(inter.serial_number) is not None:
                raise ErroVerificacao("certificado_revogado", "AC intermediária revogada")

    return cert


def validar_pacote_chaves(pacote, usuario_esperado, raiz_pem, intermediaria_pem, crl_pem=None, agora=None):
    if not isinstance(pacote, dict) or pacote.get("usuario") != usuario_esperado:
        raise ErroVerificacao("pacote_invalido", "identificador do pacote não confere")

    cert = validar_certificado_usuario(
        pacote["certificado"], usuario_esperado, raiz_pem, intermediaria_pem, crl_pem=crl_pem, agora=agora
    )

    msg_vinculo = f"vinculo-v1|{usuario_esperado}|{pacote['ed25519_pub']}|{pacote['x25519_pub']}".encode("utf-8")
    try:
        cert.public_key().verify(b64d(pacote["vinculo_cert"]), msg_vinculo, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, Exception) as exc:
        raise ErroVerificacao("vinculo_invalido", "vínculo entre Ed25519 e certificado inválido", str(exc)) from exc

    ed_pub = Ed25519PublicKey.from_public_bytes(b64d(pacote["ed25519_pub"]))
    x_pub = X25519PublicKey.from_public_bytes(b64d(pacote["x25519_pub"]))
    corpo = {k: pacote[k] for k in ("usuario", "ed25519_pub", "x25519_pub", "certificado", "publicado_em", "vinculo_cert")}
    try:
        ed_pub.verify(b64d(pacote["assinatura_ed25519"]), canonical_json(corpo))
    except (InvalidSignature, Exception) as exc:
        raise ErroVerificacao("assinatura_pacote_invalida", "assinatura Ed25519 do pacote inválida", str(exc)) from exc

    return ed_pub, x_pub, impressao_digital_pacote(pacote)


# ---------------------------------------------------------------------------
# Etapa 5 — Envio de mensagens E2EE (X25519 efêmera + HKDF + AES-GCM + Ed25519)
# ---------------------------------------------------------------------------

def criar_envelope(remetente: str, destinatario: str, texto: str, remetente_ed_priv, destinatario_x_pub, momento=None):
    efemera_priv = X25519PrivateKey.generate()
    efemera_pub_bytes = efemera_priv.public_key().public_bytes_raw()
    segredo = efemera_priv.exchange(destinatario_x_pub)

    sal = os.urandom(16)
    info = f"{PROTOCOLO_NOME}|{remetente}|{destinatario}".encode("utf-8")
    chave_msg = HKDF(algorithm=hashes.SHA256(), length=32, salt=sal, info=info).derive(segredo)

    try:
        agora = momento or datetime.now(timezone.utc)
        cabecalho = {
            "versao": PROTOCOLO_VERSAO,
            "de": remetente,
            "para": destinatario,
            "id": b64e(os.urandom(16)),
            "momento": agora.isoformat(),
            "efemera_pub": b64e(efemera_pub_bytes),
            "sal": b64e(sal),
        }
        cabecalho_bytes = canonical_json(cabecalho)
        nonce = os.urandom(12)
        cifrado = AESGCM(chave_msg).encrypt(nonce, texto.encode("utf-8"), cabecalho_bytes)
        assinatura = remetente_ed_priv.sign(cabecalho_bytes + nonce + cifrado)

        return {
            "cabecalho": cabecalho,
            "nonce": b64e(nonce),
            "cifrado": b64e(cifrado),
            "assinatura": b64e(assinatura),
        }
    finally:
        del chave_msg, segredo, efemera_priv


# ---------------------------------------------------------------------------
# Etapa 6 — Recebimento com as 6 verificações em ordem estrita
# ---------------------------------------------------------------------------

def abrir_envelope(
    envelope,
    destinatario_local,
    destinatario_x_priv,
    pacote_remetente,
    raiz_pem,
    intermediaria_pem,
    crl_pem,
    ids_recebidos: set[str],
    chave_fixada_esperada: str | None = None,
    agora=None,
):
    agora = agora or datetime.now(timezone.utc)
    cab = envelope.get("cabecalho", {})
    remetente, destinatario, msg_id = cab.get("de", ""), cab.get("para", ""), cab.get("id", "")

    # 1. Destinatário do cabeçalho == usuário local
    if destinatario != destinatario_local:
        raise ErroVerificacao("destinatario_invalido", "destinatário não confere")

    # 2. Pacote do remetente válido (cadeia, validade, LCR e chave fixada)
    ed_pub_rem, _x_rem, fp_rem = validar_pacote_chaves(
        pacote_remetente, remetente, raiz_pem, intermediaria_pem, crl_pem=crl_pem, agora=agora
    )
    if chave_fixada_esperada is not None and fp_rem != chave_fixada_esperada:
        raise ErroVerificacao("chave_alterada", f"ALERTA: chave pública fixada de '{remetente}' foi alterada")

    # 3. Assinatura Ed25519 (SEMPRE antes de decifrar!)
    cab_bytes = canonical_json(cab)
    nonce, cifrado, assinatura = b64d(envelope["nonce"]), b64d(envelope["cifrado"]), b64d(envelope["assinatura"])
    try:
        ed_pub_rem.verify(assinatura, cab_bytes + nonce + cifrado)
    except InvalidSignature as exc:
        raise ErroVerificacao("assinatura_invalida", "assinatura inválida") from exc

    # 4. Janela de tempo (-7 dias a +5 minutos)
    momento_msg = datetime.fromisoformat(cab["momento"])
    if momento_msg.tzinfo is None:
        momento_msg = momento_msg.replace(tzinfo=timezone.utc)
    if momento_msg > agora + JANELA_FUTURO:
        raise ErroVerificacao("momento_futuro", "carimbo de tempo no futuro")
    if momento_msg < agora - JANELA_PASSADO:
        raise ErroVerificacao("momento_expirado", "mensagem antiga fora da janela aceitável")

    # 5. Proteção contra repetição (replay)
    if not msg_id or msg_id in ids_recebidos:
        raise ErroVerificacao("mensagem_repetida", "mensagem repetida")

    # 6. Derivação HKDF + decifragem AES-256-GCM com cabeçalho em AAD
    efemera_pub = X25519PublicKey.from_public_bytes(b64d(cab["efemera_pub"]))
    segredo = destinatario_x_priv.exchange(efemera_pub)
    info = f"{PROTOCOLO_NOME}|{remetente}|{destinatario}".encode("utf-8")
    chave_msg = HKDF(algorithm=hashes.SHA256(), length=32, salt=b64d(cab["sal"]), info=info).derive(segredo)
    try:
        return AESGCM(chave_msg).decrypt(nonce, cifrado, cab_bytes).decode("utf-8"), fp_rem
    except InvalidTag as exc:
        raise ErroVerificacao("integridade_falhou", "adulteração detectada na decifragem AES-GCM") from exc
    finally:
        del chave_msg, segredo
