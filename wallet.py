#!/usr/bin/env python3
"""
Carteira MiniCoin (Ed25519). Fala com um no via HTTP.

    python wallet.py new                          cria wallet.json
    python wallet.py address                      mostra seu endereco
    python wallet.py balance [--address mc...]    saldo
    python wallet.py send mcDESTINO 12.5 [--fee 0.0001]
    python wallet.py history                      ultimas transacoes

Use --node http://host:porta para escolher o no (padrao http://localhost:5000)
e --file para outro arquivo de carteira.

IMPORTANTE: wallet.json guarda sua chave privada. Quem tiver o arquivo
controla seus fundos. Faca backup e nunca compartilhe.
"""
import argparse
import json
import os
import sys
from decimal import Decimal, InvalidOperation
from urllib import request as urlrequest
from urllib.error import HTTPError

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from blockchain import ADDR_RE, COIN, TICKER, addr_from_pub, tx_message


def fmt(units):
    return f"{Decimal(units) / COIN:.8f} {TICKER}"


def parse_amount(text):
    try:
        v = Decimal(text) * COIN
    except InvalidOperation:
        sys.exit(f"Valor invalido: {text}")
    if v != v.to_integral_value() or v < 0:
        sys.exit("Use no maximo 8 casas decimais e valores positivos.")
    return int(v)


def call(node, path, data=None):
    body = None if data is None else json.dumps(data).encode()
    req = urlrequest.Request(node.rstrip("/") + path, data=body, headers={"Content-Type": "application/json"})
    try:
        with urlrequest.urlopen(req, timeout=8) as r:
            return json.loads(r.read().decode())
    except HTTPError as e:
        return json.loads(e.read().decode())
    except OSError as e:
        sys.exit(f"Nao consegui falar com o no {node}: {e}")


def load_wallet(path):
    if not os.path.exists(path):
        sys.exit(f"{path} nao existe. Rode: python wallet.py new")
    with open(path, encoding="utf-8") as f:
        w = json.load(f)
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(w["private_key"]))
    return key, w


def cmd_new(a):
    if os.path.exists(a.file):
        sys.exit(f"{a.file} ja existe; nao vou sobrescrever sua chave.")
    key = Ed25519PrivateKey.generate()
    priv = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()
    pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    w = {"address": addr_from_pub(pub), "public_key": pub, "private_key": priv}
    fd = os.open(a.file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(w, f, indent=2)
    print(f"Carteira criada em {a.file}")
    print(f"Endereco: {w['address']}")
    print("Faca backup do arquivo: sem ele os fundos sao irrecuperaveis.")


def cmd_address(a):
    print(load_wallet(a.file)[1]["address"])


def cmd_balance(a):
    addr = a.address or load_wallet(a.file)[1]["address"]
    r = call(a.node, "/address/" + addr)
    print(f"Endereco:    {addr}")
    print(f"Saldo:       {fmt(r['balance'])}")
    print(f"Disponivel:  {fmt(r['available'])}  (descontando transacoes pendentes)")


def cmd_send(a):
    key, w = load_wallet(a.file)
    if not ADDR_RE.match(a.to):
        sys.exit("Endereco de destino invalido (esperado: mc + 40 hex).")
    amount, fee = parse_amount(a.amount), parse_amount(a.fee)
    if amount <= 0:
        sys.exit("O valor deve ser maior que zero.")
    info = call(a.node, "/address/" + w["address"])
    if info["available"] < amount + fee:
        sys.exit(f"Saldo insuficiente: disponivel {fmt(info['available'])}.")
    body = {"from": w["address"], "to": a.to, "amount": amount, "fee": fee, "nonce": info["next_nonce"]}
    tx = {**body, "pubkey": w["public_key"], "sig": key.sign(tx_message(body)).hex()}
    r = call(a.node, "/tx", tx)
    if r.get("ok"):
        print(f"Transacao enviada: {fmt(amount)} para {a.to}\nID: {r['txid']}\nAguarde ser minerada em um bloco.")
    else:
        sys.exit(f"Recusada pelo no: {r.get('error')}")


def cmd_history(a):
    addr = a.address or load_wallet(a.file)[1]["address"]
    r = call(a.node, "/address/" + addr)
    for t in r["pending"]:
        print(f"pendente  {t['from'][:10]}.. -> {t['to'][:10]}..  {fmt(t['amount'])}")
    for t in r["history"]:
        sign = "-" if t["from"] == addr else "+"
        other = t["to"] if t["from"] == addr else t["from"]
        print(f"bloco {t['block']:>5}  {sign}{fmt(t['amount'])}  {other[:14]}..")
    if not r["history"] and not r["pending"]:
        print("Sem transacoes.")


def main():
    ap = argparse.ArgumentParser(description="Carteira MiniCoin")
    ap.add_argument("--node", default="http://localhost:5000")
    ap.add_argument("--file", default="wallet.json")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("new").set_defaults(fn=cmd_new)
    sub.add_parser("address").set_defaults(fn=cmd_address)
    p = sub.add_parser("balance"); p.add_argument("--address"); p.set_defaults(fn=cmd_balance)
    p = sub.add_parser("history"); p.add_argument("--address"); p.set_defaults(fn=cmd_history)
    p = sub.add_parser("send"); p.add_argument("to"); p.add_argument("amount")
    p.add_argument("--fee", default="0.0001"); p.set_defaults(fn=cmd_send)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
