#!/usr/bin/env python3
"""
MiniCoin v2 - blockchain didatica com:

  1. Transacoes assinadas (Ed25519) e nonce anti-replay
  2. Ajuste automatico de dificuldade (alvo de tempo por bloco)
  3. Rede P2P com propagacao automatica de blocos, transacoes e peers
  4. Persistencia em disco (a cadeia sobrevive ao reinicio do no)
  5. Oferta maxima limitada com halving da recompensa
  6. Explorador de blocos web em "/" (a carteira esta em wallet.py)

Dependencia: pip install cryptography

Exemplos:
    python wallet.py new                       # cria wallet.json e mostra o endereco
    python blockchain.py --port 5000 --mine mcSEUENDERECO
    python blockchain.py --port 5001 --peer http://localhost:5000
    # abra http://localhost:5000 no navegador

Uso educacional: nao use para guardar valor real.
"""
import argparse
import copy
import hashlib
import json
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib import request as urlrequest
from urllib.parse import parse_qs, urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

# ----------------------------------------------------------------------------
# Parametros do protocolo (todos os nos precisam ter os mesmos valores)
# ----------------------------------------------------------------------------
NAME = "MiniCoin"
TICKER = "MNC"
COIN = 10 ** 8                    # 1 MNC = 100.000.000 unidades (sem floats)
INITIAL_REWARD = 50 * COIN        # recompensa inicial por bloco
HALVING_INTERVAL = 210            # a cada N blocos a recompensa cai pela metade
TARGET_BLOCK_TIME = 10            # segundos desejados por bloco
ADJUST_INTERVAL = 10              # reajusta a dificuldade a cada N blocos
MAX_TARGET = 2 ** 240             # alvo mais facil (dificuldade 1)
MAX_TXS_PER_BLOCK = 100
MAX_MEMPOOL = 5000
MAX_PEERS = 32
MAX_FUTURE_SECONDS = 120
COINBASE = "COINBASE"

ADDR_RE = re.compile(r"^mc[0-9a-f]{40}$")
PEER_RE = re.compile(r"^https?://[A-Za-z0-9.\-]+(:\d{1,5})?$")
PUBKEY_RE = re.compile(r"^[0-9a-f]{64}$")
SIG_RE = re.compile(r"^[0-9a-f]{128}$")
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
PREIMAGE_RE = re.compile(r"^([0-9a-f]{2}){1,64}$")
BASE_TX_KEYS = {"from", "to", "amount", "fee", "nonce", "pubkey", "sig"}
# Tipos de transacao. Sem "type" = transferencia comum. Os tipos htlc_* permitem trocas atomicas
# (atomic swaps): moedas travadas por um segredo (hash) e um prazo (altura de bloco).
TX_TYPES = {None: set(), "htlc_lock": {"type", "hashlock", "timeout"},
            "htlc_claim": {"type", "lock", "preimage"}, "htlc_refund": {"type", "lock"}}


# ----------------------------------------------------------------------------
# Funcoes basicas
# ----------------------------------------------------------------------------
def sha(data):
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def addr_from_pub(pub_hex):
    return "mc" + sha(bytes.fromhex(pub_hex))[:40]


def subsidy(height):
    halvings = height // HALVING_INTERVAL
    return INITIAL_REWARD >> halvings if halvings < 64 else 0


def max_supply():
    total, reward = 0, INITIAL_REWARD
    while reward > 0:
        total += reward * HALVING_INTERVAL
        reward >>= 1
    return total


def tx_body(t):
    """Campos assinados: tudo menos pubkey e sig (para transacoes comuns sao os mesmos 5 de sempre)."""
    return {k: v for k, v in t.items() if k not in ("pubkey", "sig")}


def tx_message(body):
    """Bytes que a carteira assina (prefixo evita reuso da assinatura em outro contexto)."""
    return ("mc-tx-v1:" + canon(tx_body(body))).encode()


def tx_id(t):
    return sha(canon(t))


def txs_hash(txs):
    return sha(canon([tx_id(t) for t in txs]))


def header_hash(b):
    return sha(f"{b['index']}|{b['timestamp']}|{b['prev_hash']}|{b['txs_hash']}|{b['target']}|{b['nonce']}")


def work_of(target):
    return 2 ** 256 // (target + 1)


def chain_work(chain):
    return sum(work_of(int(b["target"], 16)) for b in chain)


def genesis_block():
    b = {"index": 0, "timestamp": 0, "prev_hash": "0" * 64, "txs": [], "nonce": 0,
         "target": format(MAX_TARGET, "064x")}
    b["txs_hash"] = txs_hash([])
    b["hash"] = header_hash(b)
    return b


def next_target(chain, h):
    """Alvo exigido para o bloco de indice h, dada a cadeia chain[0..h-1]."""
    old = int(chain[h - 1]["target"], 16)
    if h % ADJUST_INTERVAL != 0:
        return old
    first = max(1, h - ADJUST_INTERVAL)       # ignora o genesis (timestamp 0)
    intervals = (h - 1) - first
    if intervals < 1:
        return old
    expected = TARGET_BLOCK_TIME * intervals
    actual = chain[h - 1]["timestamp"] - chain[first]["timestamp"]
    actual = max(1, expected // 4, min(expected * 4, actual))   # no maximo 4x por ajuste
    return max(1, min(MAX_TARGET, old * actual // expected))


# ----------------------------------------------------------------------------
# Validacao
# ----------------------------------------------------------------------------
def check_tx_stateless(t):
    """Valida formato e assinatura. Retorna mensagem de erro ou None."""
    if not isinstance(t, dict):
        return "campos da transacao invalidos"
    kind = t.get("type")
    if not isinstance(kind, (str, type(None))) or kind not in TX_TYPES or set(t.keys()) != BASE_TX_KEYS | TX_TYPES[kind]:
        return "campos da transacao invalidos"
    if not all(is_int(t[k]) for k in ("amount", "fee", "nonce")):
        return "amount/fee/nonce devem ser inteiros"
    if t["amount"] <= 0 or t["fee"] < 0 or t["nonce"] < 0 or t["amount"] > max_supply() or t["fee"] > max_supply():
        return "valores fora do limite"
    if not (isinstance(t["to"], str) and ADDR_RE.match(t["to"])):
        return "endereco de destino invalido"
    if not (isinstance(t["pubkey"], str) and PUBKEY_RE.match(t["pubkey"])):
        return "chave publica invalida"
    if not (isinstance(t["sig"], str) and SIG_RE.match(t["sig"])):
        return "assinatura mal formada"
    if addr_from_pub(t["pubkey"]) != t["from"]:
        return "a chave publica nao corresponde ao remetente"
    if kind == "htlc_lock":
        if not (isinstance(t["hashlock"], str) and HASH_RE.match(t["hashlock"])):
            return "hashlock invalido"
        if not is_int(t["timeout"]) or not 0 < t["timeout"] < 10 ** 12:
            return "timeout invalido"
    elif kind in ("htlc_claim", "htlc_refund"):
        if not (isinstance(t["lock"], str) and HASH_RE.match(t["lock"])):
            return "id do HTLC invalido"
        if t["to"] != t["from"]:
            return "em resgate/devolucao, to deve ser igual a from"
        if kind == "htlc_claim" and not (isinstance(t["preimage"], str) and PREIMAGE_RE.match(t["preimage"])):
            return "preimage invalido"
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(t["pubkey"])).verify(
            bytes.fromhex(t["sig"]), tx_message(t))
    except (InvalidSignature, ValueError):
        return "assinatura invalida"
    return None


def apply_txs(bal, nonces, txs, height, htlcs, verify=True):
    """Aplica transacoes em ordem no bloco de indice `height` (muta bal/nonces/htlcs).
    Retorna (erro, total_de_taxas). Todas as checagens de uma transacao vem antes de qualquer mudanca."""
    fees = 0
    for t in txs:
        if verify:
            err = check_tx_stateless(t)
            if err:
                return err, 0
        s = t["from"]
        if nonces.get(s, 0) != t["nonce"]:
            return f"nonce incorreto (esperado {nonces.get(s, 0)})", 0
        kind = t.get("type")
        if kind is None or kind == "htlc_lock":
            cost = t["amount"] + t["fee"]
            if bal.get(s, 0) < cost:
                return "saldo insuficiente", 0
            if kind == "htlc_lock":
                if t["timeout"] <= height:
                    return "o prazo (timeout) do HTLC ja expirou", 0
                htlcs[tx_id(t)] = {"sender": s, "to": t["to"], "amount": t["amount"], "hashlock": t["hashlock"],
                                   "timeout": t["timeout"], "state": "open", "preimage": None, "opened": height}
                bal[s] -= cost                    # o valor fica em custodia ate resgate ou devolucao
            else:
                bal[s] -= cost
                bal[t["to"]] = bal.get(t["to"], 0) + t["amount"]
        else:
            h = htlcs.get(t["lock"])
            if h is None or h["state"] != "open":
                return "HTLC inexistente ou ja encerrado", 0
            if t["amount"] != h["amount"]:
                return "o valor deve ser igual ao do HTLC", 0
            if t["fee"] > t["amount"]:
                return "taxa maior que o valor", 0
            if kind == "htlc_claim":
                if s != h["to"]:
                    return "somente o destinatario pode resgatar", 0
                if height >= h["timeout"]:
                    return "HTLC expirado: nao pode mais ser resgatado", 0
                if sha(bytes.fromhex(t["preimage"])) != h["hashlock"]:
                    return "preimage nao confere com o hashlock", 0
                h["state"], h["preimage"] = "claimed", t["preimage"]
            else:
                if s != h["sender"]:
                    return "somente quem bloqueou pode pedir a devolucao", 0
                if height < h["timeout"]:
                    return "o HTLC ainda nao expirou", 0
                h["state"] = "refunded"
            h["closed"] = height
            bal[s] = bal.get(s, 0) + t["amount"] - t["fee"]
        nonces[s] = t["nonce"] + 1
        fees += t["fee"]
    return None, fees


BLOCK_KEYS = {"index", "timestamp", "prev_hash", "txs_hash", "target", "nonce", "hash", "txs"}


def validate_block(chain, i, b, bal, nonces, htlcs):
    """Valida o bloco b como bloco de indice i sobre chain[0..i-1]. Muta bal/nonces/htlcs."""
    try:
        if not isinstance(b, dict) or set(b.keys()) != BLOCK_KEYS:
            return "campos do bloco invalidos"
        if not (is_int(b["index"]) and is_int(b["timestamp"]) and is_int(b["nonce"])
                and isinstance(b["txs"], list)
                and all(isinstance(b[k], str) for k in ("prev_hash", "txs_hash", "target", "hash"))):
            return "tipos do bloco invalidos"
        prev = chain[i - 1]
        if b["index"] != i or b["prev_hash"] != prev["hash"]:
            return "encadeamento invalido"
        if b["timestamp"] < prev["timestamp"] or b["timestamp"] > time.time() + MAX_FUTURE_SECONDS:
            return "timestamp invalido"
        expected = next_target(chain, i)
        if b["target"] != format(expected, "064x"):
            return "dificuldade incorreta"
        if b["txs_hash"] != txs_hash(b["txs"]):
            return "txs_hash incorreto"
        h = header_hash(b)
        if h != b["hash"] or int(h, 16) > expected:
            return "proof of work invalida"
        txs = b["txs"]
        if not txs or len(txs) > MAX_TXS_PER_BLOCK + 1:
            return "quantidade de transacoes invalida"
        cb = txs[0]
        if (not isinstance(cb, dict) or set(cb.keys()) != {"from", "to", "amount", "fee", "nonce"}
                or cb["from"] != COINBASE or cb["fee"] != 0 or cb["nonce"] != i
                or not is_int(cb["amount"]) or not isinstance(cb["to"], str) or not ADDR_RE.match(cb["to"])):
            return "coinbase invalida"
        err, fees = apply_txs(bal, nonces, txs[1:], i, htlcs)
        if err:
            return err
        if cb["amount"] != subsidy(i) + fees:
            return "recompensa incorreta"
        bal[cb["to"]] = bal.get(cb["to"], 0) + cb["amount"]
        return None
    except Exception as e:  # bloco malformado vindo da rede nunca deve derrubar o no
        return f"bloco malformado ({type(e).__name__})"


def validate_chain(chain):
    """Revalida a cadeia inteira. Retorna (saldos, nonces, htlcs) ou None."""
    if not isinstance(chain, list) or not chain or chain[0] != genesis_block():
        return None
    bal, nonces, htlcs = {}, {}, {}
    for i in range(1, len(chain)):
        if validate_block(chain, i, chain[i], bal, nonces, htlcs):
            return None
    return bal, nonces, htlcs


# ----------------------------------------------------------------------------
# No da rede
# ----------------------------------------------------------------------------
def http_json(url, data=None, timeout=6):
    body = None if data is None else json.dumps(data).encode()
    req = urlrequest.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urlrequest.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


class Node:
    def __init__(self, data_file, public_url):
        self.lock = threading.RLock()
        self.data_file = data_file
        self.public_url = public_url
        self.chain = [genesis_block()]
        self.bal, self.nonces, self.htlcs = {}, {}, {}
        self.mempool = {}          # txid -> tx (ordem de insercao preservada)
        self.tx_index = {}         # txid -> altura do bloco
        self.peers = set()
        self.announced = set()
        self.load()

    # --- persistencia -------------------------------------------------------
    def load(self):
        if not os.path.exists(self.data_file):
            return
        try:
            with open(self.data_file, encoding="utf-8") as f:
                data = json.load(f)
            res = validate_chain(data["chain"])
            if not res:
                raise ValueError("cadeia salva e invalida")
            self._adopt(data["chain"], *res)
            for p in data.get("peers", []):
                self.add_peer(p)
            print(f"[disco] cadeia carregada: {len(self.chain)} blocos de {self.data_file}")
        except Exception as e:
            backup = self.data_file + ".bak"
            os.replace(self.data_file, backup)
            print(f"[disco] arquivo ignorado ({e}); copia em {backup}")

    def save(self):
        tmp = self.data_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"chain": self.chain, "peers": sorted(self.peers)}, f)
        os.replace(tmp, self.data_file)

    def _adopt(self, chain, bal, nonces, htlcs):
        self.chain, self.bal, self.nonces, self.htlcs = chain, bal, nonces, htlcs
        self.tx_index = {tx_id(t): b["index"] for b in chain for t in b["txs"]}

    # --- transacoes ---------------------------------------------------------
    def _state_copy(self):
        return dict(self.bal), dict(self.nonces), copy.deepcopy(self.htlcs)

    def add_tx(self, tx):
        """Retorna ('ok', txid) | ('known', txid) | ('error', mensagem)."""
        err = check_tx_stateless(tx)
        if err:
            return "error", err
        tid = tx_id(tx)
        with self.lock:
            if tid in self.mempool or tid in self.tx_index:
                return "known", tid
            if len(self.mempool) >= MAX_MEMPOOL:
                return "error", "mempool cheia"
            # simula as pendentes e depois esta, no mesmo estado que o proximo bloco veria
            bal, nonces, htlcs = self._state_copy()
            height = len(self.chain)
            apply_txs(bal, nonces, list(self.mempool.values()), height, htlcs, verify=False)
            err, _ = apply_txs(bal, nonces, [tx], height, htlcs, verify=False)
            if err:
                return "error", err
            self.mempool[tid] = tx
        return "ok", tid

    def _revalidate_mempool(self):
        bal, nonces, htlcs = self._state_copy()
        height, keep = len(self.chain), {}
        for tid, t in self.mempool.items():
            err, _ = apply_txs(bal, nonces, [t], height, htlcs, verify=False)
            if not err:
                keep[tid] = t
        self.mempool = keep

    # --- blocos -------------------------------------------------------------
    def add_block(self, b):
        """Retorna (status, detalhe): ok | known | stale | ahead | invalid."""
        with self.lock:
            idx = b.get("index") if isinstance(b, dict) else None
            if not is_int(idx) or idx < 0:
                return "invalid", "indice invalido"
            if idx < len(self.chain):
                return ("known", "") if self.chain[idx]["hash"] == b.get("hash") else ("stale", "")
            if idx > len(self.chain):
                return "ahead", ""
            bal, nonces, htlcs = self._state_copy()
            err = validate_block(self.chain, len(self.chain), b, bal, nonces, htlcs)
            if err:
                return "invalid", err
            self.chain.append(b)
            self.bal, self.nonces, self.htlcs = bal, nonces, htlcs
            for t in b["txs"]:
                tid = tx_id(t)
                self.tx_index[tid] = b["index"]
                self.mempool.pop(tid, None)
            self._revalidate_mempool()
            self.save()
            return "ok", ""

    def replace_chain(self, new):
        res = validate_chain(new)
        if not res:
            return False
        with self.lock:
            if chain_work(new) <= chain_work(self.chain):
                return False
            pending = [t for b in self.chain[1:] for t in b["txs"][1:]] + list(self.mempool.values())
            self.mempool = {}
            self._adopt(new, *res)
            for t in pending:                     # devolve transacoes orfas a mempool
                if tx_id(t) not in self.tx_index:
                    self.add_tx(t)
            self.save()
        return True

    def template(self, miner):
        with self.lock:
            h, prev = len(self.chain), self.chain[-1]
            txs = list(self.mempool.values())[:MAX_TXS_PER_BLOCK]
            fees = sum(t["fee"] for t in txs)
            cb = {"from": COINBASE, "to": miner, "amount": subsidy(h) + fees, "fee": 0, "nonce": h}
            all_txs = [cb] + txs
            return {"index": h, "timestamp": max(int(time.time()), prev["timestamp"]),
                    "prev_hash": prev["hash"], "txs": all_txs, "txs_hash": txs_hash(all_txs),
                    "target": format(next_target(self.chain, h), "064x"), "nonce": 0}

    # --- mineracao ----------------------------------------------------------
    def mine_forever(self, miner, stop):
        while not stop.is_set():
            b = self.template(miner)
            prefix = f"{b['index']}|{b['timestamp']}|{b['prev_hash']}|{b['txs_hash']}|{b['target']}|"
            target_hex, nonce, started, found = b["target"], 0, time.time(), False
            while not found and not stop.is_set() and time.time() - started < 3:
                for n in range(nonce, nonce + 5000):
                    h = hashlib.sha256((prefix + str(n)).encode()).hexdigest()
                    if h <= target_hex:
                        b["nonce"], b["hash"], found = n, h, True
                        break
                nonce += 5000
                with self.lock:
                    if self.chain[-1]["hash"] != b["prev_hash"]:
                        break
            if found:
                status, _ = self.add_block(b)
                if status == "ok":
                    print(f"[minerador] bloco {b['index']} minerado ({len(b['txs']) - 1} tx) {b['hash'][:16]}")
                    self.broadcast("/block", b)

    # --- rede ---------------------------------------------------------------
    def add_peer(self, url):
        if not isinstance(url, str):
            return False
        url = url.strip().rstrip("/")
        with self.lock:
            if (not PEER_RE.match(url) or url == self.public_url or url in self.peers
                    or len(self.peers) >= MAX_PEERS):
                return False
            self.peers.add(url)
        return True

    @staticmethod
    def _post(peer, path, payload):
        try:
            http_json(peer + path, payload)
            return True
        except Exception:
            return False

    def broadcast(self, path, payload):
        for p in list(self.peers):
            threading.Thread(target=self._post, args=(p, path, payload), daemon=True).start()

    def sync_with(self, peer):
        info = http_json(peer + "/info")
        for p in info.get("peers", []):
            self.add_peer(p)
        with self.lock:
            mine = chain_work(self.chain)
        if int(info["work"]) <= mine:
            return False
        chain = []
        while len(chain) < info["length"]:
            page = http_json(f"{peer}/chain?start={len(chain)}&limit=200")["blocks"]
            if not page:
                break
            chain += page
        ok = self.replace_chain(chain)
        if ok:
            print(f"[rede] cadeia atualizada via {peer}: {len(self.chain)} blocos")
        return ok

    def sync_all(self):
        for p in list(self.peers):
            try:
                self.sync_with(p)
            except Exception:
                pass

    def sync_loop(self, stop):
        while not stop.is_set():
            for p in list(self.peers):
                if p not in self.announced and self._post(p, "/peers", {"peer": self.public_url}):
                    self.announced.add(p)
            self.sync_all()
            stop.wait(8)

    # --- consultas ----------------------------------------------------------
    def info(self):
        with self.lock:
            n = len(self.chain)
            blocks = [b for b in self.chain[-11:] if b["index"] > 0]
            avg = ((blocks[-1]["timestamp"] - blocks[0]["timestamp"]) / (len(blocks) - 1)
                   if len(blocks) >= 2 else None)
            return {"name": NAME, "ticker": TICKER, "coin": COIN, "length": n, "height": n - 1,
                    "tip": self.chain[-1]["hash"], "work": str(chain_work(self.chain)),
                    "difficulty": round(MAX_TARGET / next_target(self.chain, n), 2),
                    "avg_block_time": avg, "target_block_time": TARGET_BLOCK_TIME,
                    "supply": sum(self.bal.values()) + sum(h["amount"] for h in self.htlcs.values() if h["state"] == "open"),
                    "max_supply": max_supply(),
                    "next_reward": subsidy(n), "blocks_to_halving": HALVING_INTERVAL - n % HALVING_INTERVAL,
                    "mempool": len(self.mempool), "peers": sorted(self.peers), "url": self.public_url}

    def address_info(self, a):
        with self.lock:
            pending = [t for t in self.mempool.values() if t["from"] == a]
            incoming = [t for t in self.mempool.values() if t["to"] == a and t["from"] != a]
            history = []
            for b in reversed(self.chain):
                for t in reversed(b["txs"]):
                    if t["from"] == a or t["to"] == a:
                        history.append({**t, "block": b["index"], "txid": tx_id(t)})
                if len(history) >= 50:
                    break
            bal = self.bal.get(a, 0)
            nonce = self.nonces.get(a, 0)
            return {"address": a, "balance": bal, "nonce": nonce, "next_nonce": nonce + len(pending),
                    "available": bal - sum((t["fee"] - t["amount"]) if t.get("type") in ("htlc_claim", "htlc_refund")
                                           else t["amount"] + t["fee"] for t in pending),
                    "pending": pending + incoming, "history": history[:50]}

    def find_block(self, key):
        with self.lock:
            if key.isdigit() and int(key) < len(self.chain):
                return self.chain[int(key)]
            return next((b for b in self.chain if b["hash"] == key), None)

    def htlc_info(self, lid):
        with self.lock:
            h = self.htlcs.get(lid)
            if not h:
                return None
            out = {"id": lid, **h, "next_height": len(self.chain), "blocks_left": h["timeout"] - len(self.chain)}
            for t in self.mempool.values():
                if t.get("type") == "htlc_claim" and t["lock"] == lid:
                    out["pending_preimage"] = t["preimage"]
            return out

    def find_tx(self, tid):
        with self.lock:
            if tid in self.mempool:
                return {"tx": self.mempool[tid], "block": None, "confirmations": 0, "txid": tid}
            if tid in self.tx_index:
                h = self.tx_index[tid]
                t = next(t for t in self.chain[h]["txs"] if tx_id(t) == tid)
                return {"tx": t, "block": h, "confirmations": len(self.chain) - h, "txid": tid}
        return None


# ----------------------------------------------------------------------------
# Servidor HTTP
# ----------------------------------------------------------------------------
def make_handler(node, stop_event):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, obj, code=200, ctype="application/json"):
            body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            u = urlparse(self.path)
            q = parse_qs(u.query)
            parts = [p for p in u.path.split("/") if p]
            try:
                if not parts:
                    return self._send(EXPLORER_HTML.encode(), ctype="text/html")
                if parts == ["coin.svg"]:
                    return self._send(COIN_SVG.encode(), ctype="image/svg+xml")
                route, arg = parts[0], parts[1] if len(parts) > 1 else ""
                if route == "info":
                    return self._send(node.info())
                if route == "chain":
                    start = max(0, int(q.get("start", ["0"])[0]))
                    limit = min(500, max(1, int(q.get("limit", ["100"])[0])))
                    with node.lock:
                        return self._send({"length": len(node.chain), "blocks": node.chain[start:start + limit]})
                if route == "block":
                    b = node.find_block(arg)
                    return self._send(b if b else {"error": "bloco nao encontrado"}, 200 if b else 404)
                if route == "tx":
                    t = node.find_tx(arg)
                    return self._send(t if t else {"error": "transacao nao encontrada"}, 200 if t else 404)
                if route == "address" and ADDR_RE.match(arg):
                    return self._send(node.address_info(arg))
                if route == "htlc":
                    h = node.htlc_info(arg)
                    return self._send(h if h else {"error": "HTLC nao encontrado (ainda nao confirmado?)"}, 200 if h else 404)
                if route == "mempool":
                    with node.lock:
                        return self._send(list(node.mempool.values()))
                return self._send({"error": "rota nao encontrada"}, 404)
            except ValueError:
                return self._send({"error": "parametro invalido"}, 400)

        def do_POST(self):
            try:
                n = int(self.headers.get("Content-Length", 0))
                if n > 8_000_000:
                    return self._send({"error": "corpo grande demais"}, 413)
                data = json.loads(self.rfile.read(n) or b"{}")
            except (ValueError, json.JSONDecodeError):
                return self._send({"error": "JSON invalido"}, 400)
            if self.path == "/tx":
                status, info = node.add_tx(data)
                if status == "ok":
                    node.broadcast("/tx", data)       # gossip: so repassa se for novidade
                    return self._send({"ok": True, "txid": info})
                if status == "known":
                    return self._send({"ok": True, "known": True, "txid": info})
                return self._send({"ok": False, "error": info}, 400)
            if self.path == "/block":
                status, info = node.add_block(data)
                if status == "ok":
                    print(f"[rede] bloco {data['index']} recebido {data['hash'][:16]}")
                    node.broadcast("/block", data)
                elif status == "ahead":
                    threading.Thread(target=node.sync_all, daemon=True).start()
                return self._send({"status": status, "detail": info}, 400 if status == "invalid" else 200)
            if self.path == "/peers":
                node.add_peer(data.get("peer") if isinstance(data, dict) else None)
                return self._send({"peers": sorted(node.peers), "self": node.public_url})
            return self._send({"error": "rota nao encontrada"}, 404)

    return Handler


COIN_SVG = r"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="256" height="256" role="img" aria-label="MiniCoin">
  <defs>
    <linearGradient id="gold" x1="0.15" y1="0" x2="0.85" y2="1">
      <stop offset="0" stop-color="#fbe38a"/>
      <stop offset="0.5" stop-color="#e3a82b"/>
      <stop offset="1" stop-color="#a86a12"/>
    </linearGradient>
    <linearGradient id="face" x1="0.8" y1="0" x2="0.2" y2="1">
      <stop offset="0" stop-color="#f6d567"/>
      <stop offset="1" stop-color="#cf8f1e"/>
    </linearGradient>
    <linearGradient id="glyph" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#7a4708"/>
      <stop offset="1" stop-color="#5a3305"/>
    </linearGradient>
  </defs>
  <circle cx="128" cy="128" r="122" fill="url(#gold)"/>
  <circle cx="128" cy="128" r="114" fill="none" stroke="#8a5510" stroke-opacity=".55" stroke-width="7" stroke-dasharray="2.6 3.6"/>
  <circle cx="128" cy="128" r="105" fill="url(#face)" stroke="#fbe9a6" stroke-width="3"/>
  <circle cx="128" cy="128" r="93" fill="none" stroke="#9a6414" stroke-opacity=".7" stroke-width="2.5"/>
  <path d="M72 158 V86 L128 134 L184 86 V158" fill="none" stroke="#fff3c4" stroke-opacity=".7" stroke-width="17" stroke-linecap="round" stroke-linejoin="round" transform="translate(0 -2)"/>
  <path d="M72 158 V86 L128 134 L184 86 V158" fill="none" stroke="url(#glyph)" stroke-width="15" stroke-linecap="round" stroke-linejoin="round" transform="translate(0 1)"/>
  <g stroke="#6b3d07" stroke-width="3" fill="#6b3d07">
    <rect x="86" y="179" width="16" height="16" rx="3.5"/>
    <rect x="120" y="179" width="16" height="16" rx="3.5"/>
    <rect x="154" y="179" width="16" height="16" rx="3.5"/>
    <path d="M102 187 H120 M136 187 H154" fill="none"/>
  </g>
  <path d="M46 100 A90 90 0 0 1 132 38" fill="none" stroke="#fff" stroke-opacity=".55" stroke-width="6" stroke-linecap="round"/>
</svg>"""


EXPLORER_HTML = r"""<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MiniCoin Explorer</title>
<link rel="icon" type="image/svg+xml" href="/coin.svg">
<script>try{var t=localStorage.getItem("theme");if(t==="dark"||t==="light")document.documentElement.dataset.theme=t}catch(e){}</script>
<style>
:root{--bg:#f6f7f9;--card:#fff;--fg:#14171a;--mut:#667085;--line:#e4e7ec;--acc:#2563eb;--ok:#15803d}
@media(prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#0e1116;--card:#161b22;--fg:#e6e9ee;--mut:#8b95a5;--line:#262d38;--acc:#6ea8ff;--ok:#4ade80;color-scheme:dark}}
:root[data-theme="dark"]{--bg:#0e1116;--card:#161b22;--fg:#e6e9ee;--mut:#8b95a5;--line:#262d38;--acc:#6ea8ff;--ok:#4ade80;color-scheme:dark}
:root[data-theme="light"]{color-scheme:light}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}
main{max-width:1000px;margin:0 auto;padding:20px 16px 60px}
header{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:16px}button.ghost{background:transparent;color:var(--fg);border:1px solid var(--line);padding:8px 12px;font-size:14px}button.ghost:hover{border-color:var(--acc)}h1{font-size:22px;margin:0;display:flex;align-items:center;gap:12px}h1 img{filter:drop-shadow(0 2px 4px rgba(0,0,0,.25))}h2{font-size:15px;margin:26px 0 8px;color:var(--mut);font-weight:600;text-transform:uppercase;letter-spacing:.04em}
form{display:flex;gap:8px}input{flex:1;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--fg);font:inherit}
button{padding:10px 16px;border:0;border-radius:8px;background:var(--acc);color:#fff;font:inherit;cursor:pointer}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-top:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.card b{display:block;font-size:12px;color:var(--mut);font-weight:500}.card span{font-size:18px;font-weight:600}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{padding:8px 12px;text-align:left;border-bottom:1px solid var(--line);font-size:14px;white-space:nowrap}
th{color:var(--mut);font-weight:500;font-size:12px}tr:last-child td{border:0}
.wrap{overflow-x:auto}a{color:var(--acc);text-decoration:none}.mono{font-family:ui-monospace,monospace;font-size:13px}
pre{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px;overflow:auto;font-size:12px}
.mut{color:var(--mut)}.ok{color:var(--ok)}
</style></head><body><main>
<header><h1><img src="/coin.svg" alt="MiniCoin" width="48" height="48"><span>MiniCoin Explorer</span></h1><button id="theme" class="ghost" type="button" aria-label="Alternar tema claro/escuro"></button></header>
<form id="f"><input id="q" placeholder="Numero do bloco, hash, id de transacao ou endereco (mc...)"><button>Buscar</button></form>
<div class="grid" id="stats"></div>
<div id="detail"></div>
<h2>Ultimos blocos</h2><div class="wrap"><table id="blocks"></table></div>
<h2>Mempool</h2><div class="wrap"><table id="mempool"></table></div>
</main>
<script>
const $=s=>document.querySelector(s);
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let COIN=1e8;
const fmt=n=>(n/COIN).toLocaleString('pt-BR',{maximumFractionDigits:8});
const short=h=>h.length>20?h.slice(0,10)+'...'+h.slice(-6):h;
const lnk=(q,label)=>`<a href="#" class="mono" data-q="${esc(q)}">${esc(label??short(q))}</a>`;
const j=u=>fetch(u).then(r=>r.json());
const ago=t=>{const s=Math.max(0,Math.floor(Date.now()/1000-t));return s<60?s+'s':s<3600?Math.floor(s/60)+'min':Math.floor(s/3600)+'h'};
const who=a=>a==='COINBASE'?'<span class="mut">recompensa</span>':lnk(a);
const txRows=(txs,blk)=>`<div class="wrap"><table><tr><th>ID</th><th>De</th><th>Para</th><th>Valor</th><th>Taxa</th>${blk?'<th>Bloco</th>':''}</tr>`+
 txs.map(t=>`<tr><td>${lnk(t.txid||'',t.txid?short(t.txid):'-')}</td><td>${who(t.from)}</td><td>${lnk(t.to)}</td><td>${fmt(t.amount)}</td><td>${fmt(t.fee)}</td>${blk?`<td>${lnk(String(t.block))}</td>`:''}</tr>`).join('')+'</table></div>';
async function stats(){
 const i=await j('/info');COIN=i.coin;
 const c=[['Altura',i.height],['Dificuldade',i.difficulty],['Tempo medio',(i.avg_block_time==null?'-':i.avg_block_time.toFixed(1)+'s')+' / alvo '+i.target_block_time+'s'],
 ['Oferta',fmt(i.supply)+' de '+fmt(i.max_supply)],['Recompensa',fmt(i.next_reward)],['Halving em',i.blocks_to_halving+' blocos'],['Mempool',i.mempool],['Peers',i.peers.length]];
 $('#stats').innerHTML=c.map(([k,v])=>`<div class="card"><b>${esc(k)}</b><span>${esc(v)}</span></div>`).join('');
 const bs=(await j(`/chain?start=${Math.max(0,i.length-15)}&limit=15`)).blocks.reverse();
 $('#blocks').innerHTML='<tr><th>Bloco</th><th>Idade</th><th>Tx</th><th>Minerador</th><th>Hash</th></tr>'+bs.map(b=>`<tr><td>${lnk(String(b.index))}</td><td>${b.index?ago(b.timestamp):'-'}</td><td>${Math.max(0,b.txs.length-1)}</td><td>${b.txs[0]?lnk(b.txs[0].to):'-'}</td><td>${lnk(b.hash)}</td></tr>`).join('');
 const m=await j('/mempool');
 $('#mempool').innerHTML=m.length?'<tr><th>De</th><th>Para</th><th>Valor</th><th>Taxa</th></tr>'+m.map(t=>`<tr><td>${lnk(t.from)}</td><td>${lnk(t.to)}</td><td>${fmt(t.amount)}</td><td>${fmt(t.fee)}</td></tr>`).join(''):'<tr><td class="mut">vazia</td></tr>';
}
async function show(q){
 q=q.trim().toLowerCase();let h='';
 if(/^\d+$/.test(q)||/^[0-9a-f]{64}$/.test(q)){
  let r=await fetch('/block/'+q);
  if(r.ok){const b=await r.json();h=`<h2>Bloco ${b.index}</h2><div class="card mono">hash ${esc(b.hash)}<br>anterior ${lnk(b.prev_hash)}<br>alvo ${esc(b.target.slice(0,16))}... &middot; nonce ${b.nonce} &middot; ${b.index?new Date(b.timestamp*1000).toLocaleString('pt-BR'):'genesis'}</div>`+
   (b.txs.length?txRows(b.txs.map(t=>({...t,txid:''})),false):'')+`<pre>${esc(JSON.stringify(b,null,1))}</pre>`}
  else if(q.length===64){r=await fetch('/tx/'+q);if(r.ok){const t=await r.json();
   h=`<h2>Transacao</h2><div class="card mono">${esc(t.txid)}<br>${t.block==null?'<span class="mut">pendente na mempool</span>':'<span class="ok">confirmada</span> no bloco '+lnk(String(t.block))+' ('+t.confirmations+' confirmacoes)'}</div>`+txRows([{...t.tx,txid:t.txid}],false)+`<pre>${esc(JSON.stringify(t.tx,null,1))}</pre>`}}
 }else if(/^mc[0-9a-f]{40}$/.test(q)){
  const a=await j('/address/'+q);
  h=`<h2>Endereco</h2><div class="card mono">${esc(a.address)}<br>saldo <b>${fmt(a.balance)}</b> ${a.available!==a.balance?'(disponivel '+fmt(a.available)+')':''} &middot; nonce ${a.nonce}</div>`+(a.history.length?txRows(a.history,true):'<p class="mut">sem transacoes</p>');
 }
 $('#detail').innerHTML=h||'<p class="mut">Nada encontrado.</p>';
 $('#detail').scrollIntoView({behavior:'smooth'});
}
$('#f').onsubmit=e=>{e.preventDefault();show($('#q').value)};
document.addEventListener('click',e=>{const a=e.target.closest('a[data-q]');if(a){e.preventDefault();$('#q').value=a.dataset.q;show(a.dataset.q)}});
const root=document.documentElement,mq=matchMedia('(prefers-color-scheme: dark)');
const cur=()=>root.dataset.theme||(mq.matches?'dark':'light');
const paint=()=>{$('#theme').textContent=cur()==='dark'?'\u2600 Claro':'\u263E Escuro'};
$('#theme').onclick=()=>{const n=cur()==='dark'?'light':'dark';root.dataset.theme=n;try{localStorage.setItem('theme',n)}catch(e){}paint()};
mq.addEventListener('change',paint);paint();
stats();setInterval(stats,5000);
</script></body></html>"""


# ----------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description=f"No {NAME}")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--mine", metavar="ENDERECO", help="minera continuamente para este endereco")
    ap.add_argument("--peer", action="append", default=[], help="URL de outro no (repetivel)")
    ap.add_argument("--data", help="arquivo da cadeia (padrao: chain_<porta>.json)")
    ap.add_argument("--public-url", help="URL pela qual outros nos te alcancam")
    a = ap.parse_args()
    if a.mine and not ADDR_RE.match(a.mine):
        sys.exit("Endereco de mineracao invalido (esperado: mc + 40 hex). Crie um com: python wallet.py new")

    node = Node(a.data or f"chain_{a.port}.json", (a.public_url or f"http://localhost:{a.port}").rstrip("/"))
    for p in a.peer:
        node.add_peer(p)
    stop = threading.Event()
    threading.Thread(target=node.sync_loop, args=(stop,), daemon=True).start()
    if a.mine:
        threading.Thread(target=node.mine_forever, args=(a.mine, stop), daemon=True).start()

    server = ThreadingHTTPServer((a.host, a.port), make_handler(node, stop))
    print(f"{NAME} rodando em {node.public_url}  (explorador no mesmo endereco)")
    print(f"Oferta maxima: {max_supply() / COIN:,.0f} {TICKER} | halving a cada {HALVING_INTERVAL} blocos | "
          f"alvo {TARGET_BLOCK_TIME}s/bloco")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        with node.lock:
            node.save()
        print("\nNo encerrado, cadeia salva.")


if __name__ == "__main__":
    main()
