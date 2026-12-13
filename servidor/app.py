import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from flask import Flask, g, jsonify, request

app = Flask(__name__)
DB_PATH = os.environ.get("DB_PATH", "/dados/mensageiro.db")


def get_db():
    if "db" not in g:
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS chaves_publicas (
            usuario TEXT PRIMARY KEY,
            pacote_json TEXT NOT NULL,
            atualizado_em TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS mensagens (
            row_id INTEGER PRIMARY KEY AUTOINCREMENT,
            msg_id TEXT NOT NULL,
            remetente TEXT NOT NULL,
            destinatario TEXT NOT NULL,
            envelope_json TEXT NOT NULL,
            recebido_em TEXT NOT NULL,
            entregue INTEGER NOT NULL DEFAULT 0
        );
        """
    )
    conn.commit()
    conn.close()


def extrair_cn(dn: str):
    if not dn:
        return None
    m = re.search(r"(?:^|[,/])\s*CN=([^,/]+)", dn)
    return m.group(1).strip() if m else None


@app.before_request
def autenticar_mtls():
    verify = request.headers.get("X-SSL-Client-Verify", "")
    dn = request.headers.get("X-SSL-Client-S-DN", "")
    serial = request.headers.get("X-SSL-Client-Serial", "")

    if verify != "SUCCESS":
        return jsonify({"erro": "Acesso negado: certificado de cliente não verificado."}), 403

    cn = extrair_cn(dn)
    if not cn:
        return jsonify({"erro": "Acesso negado: CN ausente no certificado."}), 403

    g.usuario = cn
    g.serial = serial


@app.route("/status", methods=["GET"])
def status():
    return jsonify({"status": "ok", "usuario": g.usuario, "serial": g.serial})


@app.route("/chaves", methods=["GET"])
def listar_chaves():
    rows = get_db().execute(
        "SELECT usuario, atualizado_em FROM chaves_publicas ORDER BY usuario"
    ).fetchall()
    return jsonify(
        {"usuarios": [{"usuario": r["usuario"], "atualizado_em": r["atualizado_em"]} for r in rows]}
    )


@app.route("/chaves", methods=["POST"])
def publicar_chaves():
    pacote = request.get_json(silent=True)
    if not isinstance(pacote, dict) or not pacote.get("usuario"):
        return jsonify({"erro": "Pacote inválido."}), 400

    # Regra Etapa 4: CN do mTLS deve coincidir com o usuário do pacote
    if pacote["usuario"] != g.usuario:
        return jsonify({"erro": f"Não autorizado: '{g.usuario}' não pode publicar como '{pacote['usuario']}'."}), 403

    agora = datetime.now(timezone.utc).isoformat()
    db = get_db()
    db.execute(
        """
        INSERT INTO chaves_publicas (usuario, pacote_json, atualizado_em)
        VALUES (?, ?, ?)
        ON CONFLICT(usuario) DO UPDATE SET
            pacote_json = excluded.pacote_json,
            atualizado_em = excluded.atualizado_em
        """,
        (pacote["usuario"], json.dumps(pacote, sort_keys=True), agora),
    )
    db.commit()
    return jsonify({"status": "publicado", "usuario": pacote["usuario"]}), 201


@app.route("/chaves/<usuario>", methods=["GET"])
def obter_chaves(usuario):
    row = get_db().execute(
        "SELECT pacote_json FROM chaves_publicas WHERE usuario = ?", (usuario,)
    ).fetchone()
    if not row:
        return jsonify({"erro": f"Chaves de '{usuario}' não encontradas."}), 404
    return jsonify(json.loads(row["pacote_json"]))


@app.route("/mensagens", methods=["POST"])
def enviar_mensagem():
    envelope = request.get_json(silent=True)
    if not isinstance(envelope, dict) or not isinstance(envelope.get("cabecalho"), dict):
        return jsonify({"erro": "Envelope inválido."}), 400

    cab = envelope["cabecalho"]
    remetente, destinatario, msg_id = cab.get("de"), cab.get("para"), cab.get("id")
    if not remetente or not destinatario or not msg_id:
        return jsonify({"erro": "Cabeçalho incompleto."}), 400

    # Regra Etapa 5: remetente do cabeçalho deve coincidir com o mTLS
    if remetente != g.usuario:
        return jsonify({"erro": f"Não autorizado: '{g.usuario}' não pode enviar como '{remetente}'."}), 403

    agora = datetime.now(timezone.utc).isoformat()
    db = get_db()
    cur = db.execute(
        """
        INSERT INTO mensagens (msg_id, remetente, destinatario, envelope_json, recebido_em, entregue)
        VALUES (?, ?, ?, ?, ?, 0)
        """,
        (msg_id, remetente, destinatario, json.dumps(envelope, sort_keys=True), agora),
    )
    db.commit()
    return jsonify({"status": "armazenado", "row_id": cur.lastrowid, "id": msg_id}), 201


@app.route("/mensagens", methods=["GET"])
def receber_mensagens():
    rows = get_db().execute(
        "SELECT row_id, envelope_json FROM mensagens WHERE destinatario = ? AND entregue = 0 ORDER BY row_id ASC",
        (g.usuario,),
    ).fetchall()
    return jsonify(
        {"mensagens": [{"row_id": r["row_id"], "envelope": json.loads(r["envelope_json"])} for r in rows]}
    )


@app.route("/mensagens/<int:row_id>/confirmar", methods=["POST"])
def confirmar_mensagem(row_id):
    db = get_db()
    cur = db.execute("DELETE FROM mensagens WHERE row_id = ? AND destinatario = ?", (row_id, g.usuario))
    db.commit()
    if cur.rowcount == 0:
        return jsonify({"erro": "Mensagem não encontrada."}), 404
    return jsonify({"status": "removida", "row_id": row_id})


init_db()