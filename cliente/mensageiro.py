#!/usr/bin/env python3
"""
CLI do Mensageiro Seguro — Rede Cerrado Saúde.

Comandos:
  registrar <usuario>                 Gera os 3 pares de chaves, salva cofre cifrado e cria CSR
  publicar <usuario>                  Publica pacote de chaves assinado no servidor via mTLS
  listar                              Lista usuários publicados no diretório do servidor
  enviar <destinatario> "<texto>"     Cifra (E2EE), assina e envia mensagem
  receber                             Baixa, valida (6 etapas) e decifra mensagens pendentes
  atacar <cenario>                    Executa cenários de ataque da Eva (Etapa 7)
"""

from __future__ import annotations

import argparse
import contextlib
import getpass
import json
import logging
import os
import sqlite3
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from typing import Any

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import cripto

BASE_URL = os.environ.get("MENSAGEIRO_URL", "https://mensageiro.lab:8443")
PKI_DIR = os.environ.get("PKI_DIR", "/pki")
DADOS_BASE = os.environ.get("DADOS_BASE", "/dados")
SRV_VOLUME = os.environ.get("SRV_VOLUME", "/srv_volume")


def dir_usuario(u: str) -> str:
    return os.path.join(DADOS_BASE, u)

def caminho_cofre(u: str) -> str:
    return os.path.join(dir_usuario(u), "chaves.enc")

def caminho_historico(u: str) -> str:
    return os.path.join(dir_usuario(u), "historico.enc")

def caminho_fixadas(u: str) -> str:
    return os.path.join(dir_usuario(u), "chaves_fixadas.json")

def caminho_ids_recebidos(u: str) -> str:
    return os.path.join(dir_usuario(u), "ids_recebidos.json")

def caminho_cert_usuario(u: str) -> str:
    return os.path.join(PKI_DIR, "certs", f"{u}.pem")

def caminho_csr_usuario(u: str) -> str:
    return os.path.join(PKI_DIR, "csrs", f"{u}.csr")


def obter_logger(usuario: str) -> logging.Logger:
    os.makedirs(dir_usuario(usuario), exist_ok=True)
    logger = logging.getLogger(f"mensageiro.{usuario}")
    if not logger.handlers:
        logger.setLevel(logging.INFO)
        fh = logging.FileHandler(os.path.join(dir_usuario(usuario), "mensageiro.log"), encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        logger.addHandler(fh)
    return logger


def obter_senha(usuario: str, senha_arg: str | None) -> str:
    if senha_arg is not None:
        return senha_arg
    for var in (f"SENHA_{usuario.upper()}", "MENSAGEIRO_SENHA"):
        if os.environ.get(var):
            return os.environ[var]
    if sys.stdin.isatty():
        return getpass.getpass(f"Senha de {usuario}: ")
    print("ERRO: informe a senha via --senha ou variável de ambiente.", file=sys.stderr)
    sys.exit(1)


def ler_pki_publico():
    with open(os.path.join(PKI_DIR, "raiz.pem"), "rb") as f:
        raiz = f.read()
    with open(os.path.join(PKI_DIR, "intermediaria.pem"), "rb") as f:
        inter = f.read()
    crl_path = os.path.join(PKI_DIR, "crl.pem")
    crl = open(crl_path, "rb").read() if os.path.exists(crl_path) else None
    return raiz, inter, crl


def carregar_json_local(caminho: str, padrao: Any):
    if not os.path.exists(caminho):
        return padrao
    with open(caminho, "r", encoding="utf-8") as f:
        return json.load(f)


def salvar_json_local(caminho: str, dados: Any) -> None:
    os.makedirs(os.path.dirname(caminho), exist_ok=True)
    with open(caminho, "w", encoding="utf-8") as f:
        json.dump(dados, f, indent=2, sort_keys=True)


@contextlib.contextmanager
def sessao_mtls(usuario: str, cert_priv_pem: str):
    """Abre sessão HTTPS confiando SOMENTE na AC raiz e apresentando o cert do usuário."""
    cert_path = caminho_cert_usuario(usuario)
    raiz_path = os.path.join(PKI_DIR, "raiz.pem")
    tmp_dir = "/dev/shm" if os.path.isdir("/dev/shm") else None
    fd, key_tmp = tempfile.mkstemp(prefix="mtls_", suffix=".key", dir=tmp_dir)
    try:
        os.chmod(key_tmp, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(cert_priv_pem)
        s = requests.Session()
        s.verify = raiz_path
        s.cert = (cert_path, key_tmp)
        yield s
    finally:
        if os.path.exists(key_tmp):
            os.remove(key_tmp)


# --- ETAPA 4: registrar, publicar, listar ---

def cmd_registrar(args):
    u = args.usuario
    senha = obter_senha(u, args.senha)
    chaves = cripto.gerar_chaves_usuario()
    cert_priv, _, _ = cripto.carregar_objetos_chaves(chaves)

    cripto.salvar_cofre(caminho_cofre(u), chaves, senha, aad_texto=u)
    os.makedirs(os.path.dirname(caminho_csr_usuario(u)), exist_ok=True)
    with open(caminho_csr_usuario(u), "wb") as f:
        f.write(cripto.gerar_csr(u, cert_priv))

    print(f"[OK] Usuário '{u}' registrado.")
    print(f"     Cofre cifrado: {caminho_cofre(u)}")
    print(f"     CSR gerado:    {caminho_csr_usuario(u)}")
    return 0


def cmd_publicar(args):
    u = args.usuario
    senha = obter_senha(u, args.senha)
    try:
        chaves = cripto.carregar_cofre(caminho_cofre(u), senha, aad_texto=u)
    except cripto.ErroCofre as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1

    cert_priv, ed_priv, x_priv = cripto.carregar_objetos_chaves(chaves)
    with open(caminho_cert_usuario(u), "r", encoding="ascii") as f:
        cert_pem = f.read()

    pacote = cripto.criar_pacote_chaves(u, cert_pem, cert_priv, ed_priv, x_priv)
    with sessao_mtls(u, chaves["cert_priv_pem"]) as s:
        resp = s.post(f"{BASE_URL}/chaves", json=pacote, timeout=10)
        if resp.status_code not in (200, 201):
            print(f"ERRO ({resp.status_code}): {resp.text}", file=sys.stderr)
            return 1

    print(f"[OK] Pacote de chaves de '{u}' publicado (SHA-256: {cripto.impressao_digital_pacote(pacote)[:24]}...).")
    return 0


def cmd_listar(args):
    u = args.usuario
    senha = obter_senha(u, args.senha)
    try:
        chaves = cripto.carregar_cofre(caminho_cofre(u), senha, aad_texto=u)
    except cripto.ErroCofre as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1

    with sessao_mtls(u, chaves["cert_priv_pem"]) as s:
        resp = s.get(f"{BASE_URL}/chaves", timeout=10)
        if resp.status_code != 200:
            print(f"ERRO ({resp.status_code}): {resp.text}", file=sys.stderr)
            return 1
        print("Diretório de chaves públicas:")
        for item in resp.json().get("usuarios", []):
            print(f"  - {item['usuario']} (em {item['atualizado_em']})")
    return 0


# --- ETAPA 5: enviar ---

def cmd_enviar(args):
    rem, dest, texto = args.usuario, args.destinatario, args.texto
    senha = obter_senha(rem, args.senha)
    logger = obter_logger(rem)
    try:
        chaves = cripto.carregar_cofre(caminho_cofre(rem), senha, aad_texto=rem)
    except cripto.ErroCofre as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1

    _, ed_priv, _ = cripto.carregar_objetos_chaves(chaves)
    raiz_pem, inter_pem, crl_pem = ler_pki_publico()

    with sessao_mtls(rem, chaves["cert_priv_pem"]) as s:
        resp = s.get(f"{BASE_URL}/chaves/{dest}", timeout=10)
        if resp.status_code != 200:
            print(f"ERRO: chaves de '{dest}' não encontradas.", file=sys.stderr)
            return 1

        try:
            _, dest_x_pub, fp_dest = cripto.validar_pacote_chaves(resp.json(), dest, raiz_pem, inter_pem, crl_pem)
        except cripto.ErroVerificacao as exc:
            logger.warning("Envio bloqueado para %s: %s", dest, exc.mensagem)
            print(f"BLOQUEADO: pacote de '{dest}' inválido — {exc.mensagem}.", file=sys.stderr)
            return 2

        # Fixação de chave (TOFU)
        fixadas = carregar_json_local(caminho_fixadas(rem), {})
        if dest not in fixadas:
            fixadas[dest] = fp_dest
            salvar_json_local(caminho_fixadas(rem), fixadas)
            print(f"[TOFU] Chave de '{dest}' fixada: {fp_dest[:24]}...")
        elif fixadas[dest] != fp_dest:
            logger.warning("ALERTA TOFU: chave de %s mudou!", dest)
            print(f"ALERTA: a chave pública de '{dest}' foi ALTERADA!", file=sys.stderr)
            if not args.confirmar_troca:
                print("Envio cancelado. Use --confirmar-troca para aceitar.", file=sys.stderr)
                return 3
            fixadas[dest] = fp_dest
            salvar_json_local(caminho_fixadas(rem), fixadas)

        envelope = cripto.criar_envelope(rem, dest, texto, ed_priv, dest_x_pub)
        r = s.post(f"{BASE_URL}/mensagens", json=envelope, timeout=10)
        if r.status_code not in (200, 201):
            print(f"ERRO ao enviar ({r.status_code}): {r.text}", file=sys.stderr)
            return 1

    print(f"[OK] Mensagem cifrada e assinada enviada: {rem} -> {dest} (id={envelope['cabecalho']['id']})")
    return 0


# --- ETAPA 6: receber ---

def processar_recebimento(usuario: str, senha: str, manter: bool = False):
    logger = obter_logger(usuario)
    chaves = cripto.carregar_cofre(caminho_cofre(usuario), senha, aad_texto=usuario)
    _, _, x_priv = cripto.carregar_objetos_chaves(chaves)
    raiz_pem, inter_pem, crl_pem = ler_pki_publico()

    fixadas = carregar_json_local(caminho_fixadas(usuario), {})
    ids_lista = carregar_json_local(caminho_ids_recebidos(usuario), [])
    ids_set = set(ids_lista)
    aceitas, rejeitadas = [], []

    with sessao_mtls(usuario, chaves["cert_priv_pem"]) as s:
        resp = s.get(f"{BASE_URL}/mensagens", timeout=10)
        for item in resp.json().get("mensagens", []):
            row_id, env = item["row_id"], item["envelope"]
            cab = env.get("cabecalho", {})
            rem = cab.get("de", "")

            r_pkg = s.get(f"{BASE_URL}/chaves/{rem}", timeout=10)
            if r_pkg.status_code != 200:
                rejeitadas.append({"codigo": "sem_pacote", "motivo": f"pacote de '{rem}' ausente"})
                if not manter:
                    s.post(f"{BASE_URL}/mensagens/{row_id}/confirmar", timeout=10)
                continue

            try:
                texto, fp_rem = cripto.abrir_envelope(
                    env, usuario, x_priv, r_pkg.json(), raiz_pem, inter_pem, crl_pem, ids_set, fixadas.get(rem)
                )
            except cripto.ErroVerificacao as exc:
                logger.warning("Envelope row_id=%s recusado [%s]: %s", row_id, exc.codigo, exc.detalhe)
                rejeitadas.append({"codigo": exc.codigo, "motivo": exc.mensagem})
                if not manter:
                    s.post(f"{BASE_URL}/mensagens/{row_id}/confirmar", timeout=10)
                continue

            if rem not in fixadas:
                fixadas[rem] = fp_rem
                salvar_json_local(caminho_fixadas(usuario), fixadas)

            ids_set.add(cab["id"])
            ids_lista.append(cab["id"])
            salvar_json_local(caminho_ids_recebidos(usuario), ids_lista)

            reg = {"de": rem, "para": usuario, "id": cab["id"], "momento": cab.get("momento"), "texto": texto}
            hist_path = caminho_historico(usuario)
            aad_h = f"{usuario}:historico"
            hist = cripto.carregar_cofre(hist_path, senha, aad_h) if os.path.exists(hist_path) else {"mensagens": []}
            hist["mensagens"].append(reg)
            cripto.salvar_cofre(hist_path, hist, senha, aad_h)

            aceitas.append(reg)
            if not manter:
                s.post(f"{BASE_URL}/mensagens/{row_id}/confirmar", timeout=10)

    return aceitas, rejeitadas


def cmd_receber(args):
    u = args.usuario
    senha = obter_senha(u, args.senha)
    try:
        aceitas, rejeitadas = processar_recebimento(u, senha, manter=args.manter)
    except cripto.ErroCofre as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1

    if not aceitas and not rejeitadas:
        print(f"Nenhuma mensagem pendente para '{u}'.")
        return 0
    for m in aceitas:
        print(f"[MENSAGEM VÁLIDA] De: {m['de']} | Em: {m['momento']}")
        print(f"  Conteúdo: {m['texto']}")
    for r in rejeitadas:
        print(f"[MENSAGEM DESCARTADA] Motivo: {r['motivo']} (detalhes no log)")
    return 0


# --- ETAPA 7: ataques da Eva ---

def _srv_db():
    conn = sqlite3.connect(os.path.join(SRV_VOLUME, "mensageiro.db"))
    conn.row_factory = sqlite3.Row
    return conn

def _env_alice_bruno(texto: str):
    ch_a = cripto.carregar_cofre(caminho_cofre("alice"), obter_senha("alice", None), "alice")
    _, ed_a, _ = cripto.carregar_objetos_chaves(ch_a)
    raiz, inter, crl = ler_pki_publico()
    with sessao_mtls("alice", ch_a["cert_priv_pem"]) as s:
        pkg_b = s.get(f"{BASE_URL}/chaves/bruno", timeout=10).json()
    _, x_b, _ = cripto.validar_pacote_chaves(pkg_b, "bruno", raiz, inter, crl)
    return cripto.criar_envelope("alice", "bruno", texto, ed_a, x_b)

def _atk_sem_certificado():
    try:
        r = requests.get(f"{BASE_URL}/status", verify=os.path.join(PKI_DIR, "raiz.pem"), timeout=5)
        return (r.status_code == 400, f"proxy recusou sem certificado (HTTP {r.status_code})")
    except requests.exceptions.SSLError:
        return True, "handshake TLS recusado pelo proxy"

def _atk_ac_falsa():
    ca_k = ec.generate_private_key(ec.SECP256R1())
    agora = datetime.now(timezone.utc)
    ca_s = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AC Falsa Eva")])
    ca_c = (x509.CertificateBuilder().subject_name(ca_s).issuer_name(ca_s).public_key(ca_k.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(agora - timedelta(minutes=5))
            .not_valid_after(agora + timedelta(days=10))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(ca_k, hashes.SHA256()))
    ck = ec.generate_private_key(ec.SECP256R1())
    cc = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "alice")]))
          .issuer_name(ca_c.subject).public_key(ck.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(agora - timedelta(minutes=5)).not_valid_after(agora + timedelta(days=10))
          .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
          .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
          .sign(ca_k, hashes.SHA256()))
    with tempfile.NamedTemporaryFile("w", delete=False) as fc, tempfile.NamedTemporaryFile("w", delete=False) as fk:
        fc.write(cc.public_bytes(serialization.Encoding.PEM).decode())
        fk.write(ck.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode())
        cp, kp = fc.name, fk.name
    try:
        try:
            r = requests.get(f"{BASE_URL}/status", verify=os.path.join(PKI_DIR, "raiz.pem"), cert=(cp, kp), timeout=5)
            return (r.status_code in (400, 403), f"proxy recusou AC falsa (HTTP {r.status_code})")
        except requests.exceptions.SSLError:
            return True, "handshake mTLS recusado (AC desconhecida)"
    finally:
        os.remove(cp); os.remove(kp)

def _atk_publicar_como_bruno():
    ch = cripto.carregar_cofre(caminho_cofre("eva"), obter_senha("eva", None), "eva")
    cp, ed, xp = cripto.carregar_objetos_chaves(ch)
    pkg = cripto.criar_pacote_chaves("bruno", open(caminho_cert_usuario("eva")).read(), cp, ed, xp)
    with sessao_mtls("eva", ch["cert_priv_pem"]) as s:
        r = s.post(f"{BASE_URL}/chaves", json=pkg, timeout=10)
        return (r.status_code == 403, f"servidor recusou CN divergente (HTTP {r.status_code})")

def _atk_ler_servidor():
    segredo = "LAUDO_SIGILOSO_98765"
    env = _env_alice_bruno(segredo)
    ch_a = cripto.carregar_cofre(caminho_cofre("alice"), obter_senha("alice", None), "alice")
    with sessao_mtls("alice", ch_a["cert_priv_pem"]) as s:
        rid = s.post(f"{BASE_URL}/mensagens", json=env, timeout=10).json()["row_id"]
    conn = _srv_db()
    rows = conn.execute("SELECT envelope_json FROM mensagens").fetchall()
    achou = any(segredo in r["envelope_json"] for r in rows)
    conn.execute("DELETE FROM mensagens WHERE row_id = ?", (rid,))
    conn.commit(); conn.close()
    return (not achou, "nenhum texto legível encontrado no banco do servidor")

def _atk_adulterar():
    env = _env_alice_bruno("Glicemia 92 mg/dL")
    c = bytearray(cripto.b64d(env["cifrado"])); c[0] ^= 0xFF
    env["cifrado"] = cripto.b64e(bytes(c))
    conn = _srv_db()
    conn.execute("INSERT INTO mensagens (msg_id,remetente,destinatario,envelope_json,recebido_em,entregue) VALUES (?,?,?,?,?,0)",
                 (env["cabecalho"]["id"], "alice", "bruno", json.dumps(env), datetime.now(timezone.utc).isoformat()))
    conn.commit(); conn.close()
    ac, rej = processar_recebimento("bruno", obter_senha("bruno", None))
    return (not ac and bool(rej), f"Bruno recusou envelope adulterado ({rej[0]['motivo']})" if rej else "falhou")

def _atk_redirecionar():
    env = _env_alice_bruno("Laudo somente para Bruno")
    conn = _srv_db()
    conn.execute("INSERT INTO mensagens (msg_id,remetente,destinatario,envelope_json,recebido_em,entregue) VALUES (?,?,?,?,?,0)",
                 (env["cabecalho"]["id"], "alice", "eva", json.dumps(env), datetime.now(timezone.utc).isoformat()))
    conn.commit(); conn.close()
    ac, rej = processar_recebimento("eva", obter_senha("eva", None))
    return (not ac and any(r["codigo"] == "destinatario_invalido" for r in rej), rej[0]["motivo"] if rej else "falhou")

def _atk_repetir():
    env = _env_alice_bruno("Prescrição única")
    agora = datetime.now(timezone.utc).isoformat()
    for _ in range(2):
        conn = _srv_db()
        conn.execute("INSERT INTO mensagens (msg_id,remetente,destinatario,envelope_json,recebido_em,entregue) VALUES (?,?,?,?,?,0)",
                     (env["cabecalho"]["id"], "alice", "bruno", json.dumps(env), agora))
        conn.commit(); conn.close()
        ac, rej = processar_recebimento("bruno", obter_senha("bruno", None))
    return (not ac and any(r["codigo"] == "mensagem_repetida" for r in rej), rej[0]["motivo"] if rej else "falhou")

def _atk_falsificar():
    ch_e = cripto.carregar_cofre(caminho_cofre("eva"), obter_senha("eva", None), "eva")
    _, ed_e, _ = cripto.carregar_objetos_chaves(ch_e)
    raiz, inter, crl = ler_pki_publico()
    with sessao_mtls("eva", ch_e["cert_priv_pem"]) as s:
        pkg_b = s.get(f"{BASE_URL}/chaves/bruno", timeout=10).json()
    _, x_b, _ = cripto.validar_pacote_chaves(pkg_b, "bruno", raiz, inter, crl)
    env = cripto.criar_envelope("alice", "bruno", "Mensagem falsa", ed_e, x_b)
    conn = _srv_db()
    conn.execute("INSERT INTO mensagens (msg_id,remetente,destinatario,envelope_json,recebido_em,entregue) VALUES (?,?,?,?,?,0)",
                 (env["cabecalho"]["id"], "alice", "bruno", json.dumps(env), datetime.now(timezone.utc).isoformat()))
    conn.commit(); conn.close()
    ac, rej = processar_recebimento("bruno", obter_senha("bruno", None))
    return (not ac and any(r["codigo"] == "assinatura_invalida" for r in rej), rej[0]["motivo"] if rej else "falhou")

def _atk_trocar_chave():
    ch_a = cripto.carregar_cofre(caminho_cofre("alice"), obter_senha("alice", None), "alice")
    raiz, inter, crl = ler_pki_publico()
    conn = _srv_db()
    orig = conn.execute("SELECT pacote_json FROM chaves_publicas WHERE usuario='bruno'").fetchone()["pacote_json"]
    eva_p = json.loads(conn.execute("SELECT pacote_json FROM chaves_publicas WHERE usuario='eva'").fetchone()["pacote_json"])
    fix = carregar_json_local(caminho_fixadas("alice"), {})
    if "bruno" not in fix:
        fix["bruno"] = cripto.impressao_digital_pacote(json.loads(orig))
        salvar_json_local(caminho_fixadas("alice"), fix)
    eva_p["usuario"] = "bruno"
    try:
        conn.execute("UPDATE chaves_publicas SET pacote_json=? WHERE usuario='bruno'", (json.dumps(eva_p),))
        conn.commit()
        with sessao_mtls("alice", ch_a["cert_priv_pem"]) as s:
            rec = s.get(f"{BASE_URL}/chaves/bruno", timeout=10).json()
        try:
            _, _, fp_n = cripto.validar_pacote_chaves(rec, "bruno", raiz, inter, crl)
            return (fp_n != fix["bruno"], "alerta de chave alterada no cliente de Alice (TOFU)")
        except cripto.ErroVerificacao as exc:
            return True, f"substituição detectada no cliente de Alice ({exc.mensagem} + chave fixada divergente)"
    finally:
        conn.execute("UPDATE chaves_publicas SET pacote_json=? WHERE usuario='bruno'", (orig,))
        conn.commit(); conn.close()

def _atk_revogado():
    ch_e = cripto.carregar_cofre(caminho_cofre("eva"), obter_senha("eva", None), "eva")
    try:
        with sessao_mtls("eva", ch_e["cert_priv_pem"]) as s:
            r = s.get(f"{BASE_URL}/status", timeout=5)
            return (r.status_code in (400, 403), f"conexão recusada pela LCR (HTTP {r.status_code})")
    except requests.exceptions.SSLError:
        return True, "handshake mTLS recusado pela LCR no proxy"

CENARIOS = {
    "sem-certificado": _atk_sem_certificado,
    "ac-falsa": _atk_ac_falsa,
    "publicar-como-bruno": _atk_publicar_como_bruno,
    "ler-servidor": _atk_ler_servidor,
    "adulterar": _atk_adulterar,
    "redirecionar": _atk_redirecionar,
    "repetir": _atk_repetir,
    "falsificar": _atk_falsificar,
    "trocar-chave": _atk_trocar_chave,
    "revogado": _atk_revogado,
}

def cmd_atacar(args):
    lista = list(CENARIOS.keys()) if args.cenario == "todos" else [args.cenario]
    falhou = False
    for nome in lista:
        ok, motivo = CENARIOS[nome]()
        if ok:
            print(f"[ataque {nome}] BLOQUEADO — {motivo}")
        else:
            print(f"[ataque {nome}] FALHOU — {motivo}", file=sys.stderr)
            falhou = True
    return 1 if falhou else 0


def main():
    p = argparse.ArgumentParser(prog="mensageiro.py")
    sub = p.add_subparsers(dest="comando", required=True)

    p1 = sub.add_parser("registrar"); p1.add_argument("usuario"); p1.add_argument("--senha", default=None); p1.set_defaults(func=cmd_registrar)
    p2 = sub.add_parser("publicar"); p2.add_argument("usuario"); p2.add_argument("--senha", default=None); p2.set_defaults(func=cmd_publicar)
    p3 = sub.add_parser("listar"); p3.add_argument("--usuario", default="alice"); p3.add_argument("--senha", default=None); p3.set_defaults(func=cmd_listar)
    p4 = sub.add_parser("enviar"); p4.add_argument("destinatario"); p4.add_argument("texto"); p4.add_argument("--usuario", "-u", default="alice"); p4.add_argument("--senha", default=None); p4.add_argument("--confirmar-troca", action="store_true"); p4.set_defaults(func=cmd_enviar)
    p5 = sub.add_parser("receber"); p5.add_argument("--usuario", "-u", default="bruno"); p5.add_argument("--senha", default=None); p5.add_argument("--manter", action="store_true"); p5.set_defaults(func=cmd_receber)
    p6 = sub.add_parser("atacar"); p6.add_argument("cenario", choices=list(CENARIOS.keys()) + ["todos"]); p6.set_defaults(func=cmd_atacar)

    args = p.parse_args()
    return args.func(args)

if __name__ == "__main__":
    sys.exit(main())
