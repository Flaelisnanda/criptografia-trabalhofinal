"""Testes unitários das funções criptográficas de cripto.py (Etapa 8)."""

from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import cripto


def _criar_pki_teste():
    agora = datetime.now(timezone.utc)

    raiz_key = ec.generate_private_key(ec.SECP384R1())
    raiz_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AC Raiz Mensageiro TESTE")])
    raiz_cert = (
        x509.CertificateBuilder()
        .subject_name(raiz_name)
        .issuer_name(raiz_name)
        .public_key(raiz_key.public_key())
        .serial_number(1000)
        .not_valid_before(agora - timedelta(minutes=5))
        .not_valid_after(agora + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(raiz_key, hashes.SHA384())
    )

    inter_key = ec.generate_private_key(ec.SECP256R1())
    inter_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AC Intermediaria Mensageiro")])
    inter_cert = (
        x509.CertificateBuilder()
        .subject_name(inter_name)
        .issuer_name(raiz_name)
        .public_key(inter_key.public_key())
        .serial_number(1001)
        .not_valid_before(agora - timedelta(minutes=5))
        .not_valid_after(agora + timedelta(days=1825))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(raiz_key, hashes.SHA384())
    )

    def emitir_usuario(nome: str, cert_priv, serial: int) -> str:
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nome)]))
            .issuer_name(inter_name)
            .public_key(cert_priv.public_key())
            .serial_number(serial)
            .not_valid_before(agora - timedelta(minutes=5))
            .not_valid_after(agora + timedelta(days=90))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(f"{nome}@cerradosaude.lab")]), critical=False)
            .sign(inter_key, hashes.SHA256())
        )
        return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")

    def gerar_crl(seriais_revogados: list[int]) -> bytes:
        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(inter_name)
            .last_update(agora - timedelta(minutes=1))
            .next_update(agora + timedelta(days=7))
        )
        for s in seriais_revogados:
            rev = x509.RevokedCertificateBuilder().serial_number(s).revocation_date(agora).build()
            builder = builder.add_revoked_certificate(rev)
        return builder.sign(inter_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)

    return raiz_cert.public_bytes(serialization.Encoding.PEM), inter_cert.public_bytes(serialization.Encoding.PEM), emitir_usuario, gerar_crl


def test_cofre_scrypt_aes_gcm_roundtrip_e_erros():
    chaves = cripto.gerar_chaves_usuario()
    blob = cripto.cifrar_cofre_bytes(chaves, "SenhaCorreta#1", "alice")

    assert b"BEGIN PRIVATE KEY" not in blob
    assert b"ed25519_priv_b64" not in blob
    assert cripto.decifrar_cofre_bytes(blob, "SenhaCorreta#1", "alice") == chaves

    with pytest.raises(cripto.ErroCofre):
        cripto.decifrar_cofre_bytes(blob, "SenhaErrada", "alice")

    with pytest.raises(cripto.ErroCofre):
        cripto.decifrar_cofre_bytes(blob, "SenhaCorreta#1", "bruno")


def test_envelope_e2ee_duas_mensagens_iguais_sao_diferentes():
    raiz_pem, inter_pem, emitir, gerar_crl = _criar_pki_teste()
    ch_a = cripto.gerar_chaves_usuario()
    ch_b = cripto.gerar_chaves_usuario()
    ca_priv, ed_a, x_a = cripto.carregar_objetos_chaves(ch_a)
    cb_priv, ed_b, x_b = cripto.carregar_objetos_chaves(ch_b)

    pkg_a = cripto.criar_pacote_chaves("alice", emitir("alice", ca_priv, 2001), ca_priv, ed_a, x_a)
    pkg_b = cripto.criar_pacote_chaves("bruno", emitir("bruno", cb_priv, 2002), cb_priv, ed_b, x_b)
    crl_vazia = gerar_crl([])

    _, x_b_pub, _ = cripto.validar_pacote_chaves(pkg_b, "bruno", raiz_pem, inter_pem, crl_vazia)
    env1 = cripto.criar_envelope("alice", "bruno", "Mesmo texto", ed_a, x_b_pub)
    env2 = cripto.criar_envelope("alice", "bruno", "Mesmo texto", ed_a, x_b_pub)

    assert env1["cabecalho"]["efemera_pub"] != env2["cabecalho"]["efemera_pub"]
    assert env1["cabecalho"]["sal"] != env2["cabecalho"]["sal"]
    assert env1["nonce"] != env2["nonce"]
    assert env1["cifrado"] != env2["cifrado"]

    texto1, _ = cripto.abrir_envelope(env1, "bruno", x_b, pkg_a, raiz_pem, inter_pem, crl_vazia, set())
    assert texto1 == "Mesmo texto"


def test_seis_verificacoes_recebimento():
    raiz_pem, inter_pem, emitir, gerar_crl = _criar_pki_teste()
    ch_a = cripto.gerar_chaves_usuario()
    ch_b = cripto.gerar_chaves_usuario()
    ca_priv, ed_a, x_a = cripto.carregar_objetos_chaves(ch_a)
    cb_priv, ed_b, x_b = cripto.carregar_objetos_chaves(ch_b)

    pkg_a = cripto.criar_pacote_chaves("alice", emitir("alice", ca_priv, 2010), ca_priv, ed_a, x_a)
    crl_vazia = gerar_crl([])
    crl_com_alice = gerar_crl([2010])

    env = cripto.criar_envelope("alice", "bruno", "Laudo confidencial", ed_a, x_b.public_key())

    with pytest.raises(cripto.ErroVerificacao) as e1:
        cripto.abrir_envelope(env, "eva", x_b, pkg_a, raiz_pem, inter_pem, crl_vazia, set())
    assert e1.value.codigo == "destinatario_invalido"

    with pytest.raises(cripto.ErroVerificacao) as e2a:
        cripto.abrir_envelope(env, "bruno", x_b, pkg_a, raiz_pem, inter_pem, crl_com_alice, set())
    assert e2a.value.codigo == "certificado_revogado"

    with pytest.raises(cripto.ErroVerificacao) as e2b:
        cripto.abrir_envelope(env, "bruno", x_b, pkg_a, raiz_pem, inter_pem, crl_vazia, set(), chave_fixada_esperada="0" * 64)
    assert e2b.value.codigo == "chave_alterada"

    env_ad = dict(env)
    cif = bytearray(cripto.b64d(env["cifrado"]))
    cif[0] ^= 0x01
    env_ad["cifrado"] = cripto.b64e(bytes(cif))
    with pytest.raises(cripto.ErroVerificacao) as e3:
        cripto.abrir_envelope(env_ad, "bruno", x_b, pkg_a, raiz_pem, inter_pem, crl_vazia, set())
    assert e3.value.codigo == "assinatura_invalida"

    env_old = cripto.criar_envelope("alice", "bruno", "Velha", ed_a, x_b.public_key(), momento=datetime.now(timezone.utc) - timedelta(days=10))
    with pytest.raises(cripto.ErroVerificacao) as e4:
        cripto.abrir_envelope(env_old, "bruno", x_b, pkg_a, raiz_pem, inter_pem, crl_vazia, set())
    assert e4.value.codigo == "momento_expirado"

    with pytest.raises(cripto.ErroVerificacao) as e5:
        cripto.abrir_envelope(env, "bruno", x_b, pkg_a, raiz_pem, inter_pem, crl_vazia, {env["cabecalho"]["id"]})
    assert e5.value.codigo == "mensagem_repetida"

    with pytest.raises(cripto.ErroVerificacao) as e6:
        cripto.abrir_envelope(env, "bruno", x_a, pkg_a, raiz_pem, inter_pem, crl_vazia, set())
    assert e6.value.codigo == "integridade_falhou"
