#!/usr/bin/env python3
"""
MiniCoin <-> Bitcoin: troca atomica (atomic swap) com HTLC.

Ninguem precisa confiar em ninguem: ou as DUAS trocas acontecem, ou as duas
voltam para os donos originais depois do prazo. Nao existe intermediario.

    python swap.py --help

Passo a passo completo (com prazos, taxas e riscos): LEIA-ME-SWAP.md

ATENCAO: codigo experimental, SEM auditoria independente. Por padrao tudo roda
na TESTNET do Bitcoin. A mainnet exige  --network mainnet --eu-entendo-os-riscos.
Nunca troque valores que voce nao pode perder. Teste primeiro com valores de teste.
"""
import argparse
import getpass
import hashlib
import json
import math
import os
import sys
import time
from decimal import Decimal, InvalidOperation
from urllib import request as urlrequest
from urllib.error import HTTPError, URLError

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import (Prehashed, decode_dss_signature,
                                                             encode_dss_signature)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from blockchain import ADDR_RE, COIN, TICKER, addr_from_pub, tx_id, tx_message

CURVE_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
ESPLORA = {"testnet": "https://blockstream.info/testnet/api", "mainnet": "https://blockstream.info/api"}
DUST = 330            # abaixo disso a rede Bitcoin recusa a saida (P2WSH/P2WPKH)
LOCKTIME_THRESHOLD = 500_000_000


def die(msg):
    sys.exit("ERRO: " + msg)


def is_hex(s, nbytes=None):
    try:
        b = bytes.fromhex(s)
    except (ValueError, TypeError):
        return False
    return nbytes is None or len(b) == nbytes


# ----------------------------------------------------------------------------
# Segredo / hashlock (igual nas duas redes: SHA-256 do preimage de 32 bytes)
# ----------------------------------------------------------------------------
def cmd_new_secret(a):
    if os.path.exists(a.file):
        die(f"{a.file} ja existe; nao vou sobrescrever um segredo que pode estar em uso.")
    secret = os.urandom(32)
    hashlock = hashlib.sha256(secret).hexdigest()
    fd = os.open(a.file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"preimage": secret.hex(), "hashlock": hashlock}, f, indent=2)
    print(f"Segredo salvo em {a.file}  (NAO compartilhe o 'preimage' antes da hora!)")
    print(f"hashlock (pode compartilhar com a outra parte): {hashlock}")
    print("Quem revelar o preimage primeiro precisa ser quem criou a troca (o iniciador).")


# ----------------------------------------------------------------------------
# Bitcoin
# ----------------------------------------------------------------------------
def btc_init(a):
    """Seleciona a rede e devolve o nome. Mainnet exige confirmacao explicita."""
    try:
        from bitcointx import select_chain_params
    except ImportError:
        die("faltou a biblioteca do Bitcoin. Rode:  pip install python-bitcointx")
    if a.network == "mainnet":
        if not a.eu_entendo_os_riscos:
            die("mainnet = dinheiro real e codigo sem auditoria. Se ainda assim quiser, adicione "
                "--eu-entendo-os-riscos. Recomendo testar antes na testnet.")
        select_chain_params("bitcoin")
    else:
        select_chain_params("bitcoin/testnet")
    return a.network


def esplora(a, path, data=None):
    base = (a.esplora or ESPLORA[a.network]).rstrip("/")
    req = urlrequest.Request(base + path, data=None if data is None else data.encode(),
                             headers={"User-Agent": "minicoin-swap"})
    try:
        with urlrequest.urlopen(req, timeout=20) as r:
            body = r.read().decode()
    except HTTPError as e:
        die(f"servico Bitcoin respondeu {e.code}: {e.read().decode(errors='replace')[:300]}")
    except (URLError, OSError) as e:
        die(f"nao consegui falar com o servico Bitcoin ({base}): {e}")
    try:
        return json.loads(body)
    except ValueError:
        return body


def check_pub(pub_hex, what):
    if not (is_hex(pub_hex, 33) and pub_hex[:2] in ("02", "03")):
        die(f"{what}: esperado uma chave publica comprimida (66 hex comecando com 02 ou 03).")
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), bytes.fromhex(pub_hex))
    except ValueError:
        die(f"{what}: nao e um ponto valido da curva secp256k1.")


def build_script(hashlock, recipient_pub, refund_pub, locktime):
    """OP_IF sha256 <hash> == <destinatario> CHECKSIG  OP_ELSE <prazo> CLTV DROP <devolucao> CHECKSIG ENDIF"""
    from bitcointx.core.script import (CScript, OP_CHECKLOCKTIMEVERIFY, OP_CHECKSIG, OP_DROP, OP_ELSE, OP_ENDIF,
                                       OP_EQUALVERIFY, OP_IF, OP_SHA256)
    if not is_hex(hashlock, 32):
        die("hashlock deve ter 64 caracteres hexadecimais.")
    check_pub(recipient_pub, "chave publica do destinatario")
    check_pub(refund_pub, "chave publica de devolucao")
    if not (isinstance(locktime, int) and 0 < locktime < 2 ** 32):
        die("locktime invalido.")
    return CScript([OP_IF, OP_SHA256, bytes.fromhex(hashlock), OP_EQUALVERIFY, bytes.fromhex(recipient_pub),
                    OP_CHECKSIG, OP_ELSE, locktime, OP_CHECKLOCKTIMEVERIFY, OP_DROP, bytes.fromhex(refund_pub),
                    OP_CHECKSIG, OP_ENDIF])


def htlc_address(script):
    from bitcointx.wallet import P2WSHCoinAddress
    return P2WSHCoinAddress.from_redeemScript(script)


def load_btc_key(path):
    if not os.path.exists(path):
        die(f"{path} nao existe. Crie com:  python swap.py btc-newkey")
    with open(path, encoding="utf-8") as f:
        k = json.load(f)
    priv = ec.derive_private_key(int(k["private_key"], 16), ec.SECP256K1())
    return priv, k


def btc_pub_hex(priv):
    return priv.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint).hex()


def btc_sign(priv, digest):
    """ECDSA secp256k1 sobre o digest de 32 bytes; DER, S baixo, + byte SIGHASH_ALL."""
    der = priv.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256())))
    r, s = decode_dss_signature(der)
    if s > CURVE_N // 2:
        s = CURVE_N - s
    return encode_dss_signature(r, s) + b"\x01"


def cmd_btc_newkey(a):
    btc_init(a)
    if os.path.exists(a.file):
        die(f"{a.file} ja existe; nao vou sobrescrever sua chave.")
    from bitcointx.wallet import P2WPKHCoinAddress
    priv = ec.generate_private_key(ec.SECP256K1())
    n = priv.private_numbers().private_value
    pub = btc_pub_hex(priv)
    # endereco P2WPKH montado direto do hash160 da chave (evita depender da libsecp256k1)
    h160 = hashlib.new("ripemd160", hashlib.sha256(bytes.fromhex(pub)).digest()).digest()
    addr = str(P2WPKHCoinAddress.from_bytes(h160))
    fd = os.open(a.file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"network": a.network, "private_key": f"{n:064x}", "public_key": pub, "address": addr}, f, indent=2)
    print(f"Chave Bitcoin ({a.network}) criada em {a.file}")
    print(f"Chave publica (compartilhe com a outra parte): {pub}")
    print(f"Endereco para receber (bech32): {addr}")
    print("Faca backup do arquivo: quem tiver o arquivo controla os fundos.")


def cmd_btc_htlc(a):
    btc_init(a)
    script = build_script(a.hashlock, a.recipient_pub, a.refund_pub, a.locktime)
    addr = htlc_address(script)
    print(f"Rede:            {a.network}")
    print(f"Endereco HTLC:   {addr}")
    print(f"Script (hex):    {script.hex()}")
    print(f"Prazo (locktime): {a.locktime}  ({fmt_locktime(a.locktime)})")
    print("\nPara travar o Bitcoin, envie o valor combinado para o ENDERECO HTLC (de qualquer carteira).")
    print("Guarde o script: ele e necessario para resgatar/devolver. Dele da para refazer o endereco.")


def fmt_locktime(lt):
    if lt >= LOCKTIME_THRESHOLD:
        return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(lt))
    return f"altura de bloco {lt}"


def parse_script(hex_script):
    from bitcointx.core.script import CScript
    if not is_hex(hex_script):
        die("--script deve ser hexadecimal.")
    return CScript(bytes.fromhex(hex_script))


def extract_params(script):
    """Le hashlock, chaves e prazo de volta do script (para checar o que vamos gastar)."""
    items = list(script)
    try:
        hashlock, rec, locktime, refund = items[2], items[4], items[7], items[10]
        ok = (len(items) == 13 and bytes(hashlock).hex() and len(bytes(hashlock)) == 32
              and len(bytes(rec)) == 33 and len(bytes(refund)) == 33)
        if not ok:
            raise ValueError
        lt = int(locktime) if isinstance(locktime, int) else int.from_bytes(bytes(locktime), "little")
        return bytes(hashlock).hex(), bytes(rec).hex(), bytes(refund).hex(), lt
    except (IndexError, ValueError, TypeError):
        die("esse script nao e um HTLC da MiniCoin.")


def get_utxo(a, script):
    addr = htlc_address(script)
    if a.utxo:
        try:
            txid, vout, sats = a.utxo.split(":")
            assert is_hex(txid, 32)
            return txid, int(vout), int(sats)
        except (ValueError, AssertionError):
            die("--utxo deve ser  txid:vout:satoshis")
    utxos = [u for u in esplora(a, f"/address/{addr}/utxo") if u.get("status", {}).get("confirmed")]
    if not utxos:
        die(f"nenhuma saida confirmada em {addr}. Aguarde a confirmacao ou informe --utxo txid:vout:satoshis.")
    if len(utxos) > 1:
        die("ha mais de uma saida no endereco; escolha uma com --utxo txid:vout:satoshis")
    u = utxos[0]
    return u["txid"], u["vout"], u["value"]


def build_spend(script, utxo, dest, priv, mode, preimage, locktime, fee_rate):
    """Monta e assina a transacao de resgate (mode='claim') ou devolucao (mode='refund')."""
    from bitcointx.core import (COutPoint, CMutableTransaction, CMutableTxIn, CMutableTxOut, CTxInWitness,
                                CTxWitness, lx)
    from bitcointx.core.script import SIGHASH_ALL, SIGVERSION_WITNESS_V0, CScriptWitness, SignatureHash
    txid, vout, sats = utxo

    def make(fee):
        value = sats - fee
        if value < DUST:
            die(f"a saida ficaria com {value} sat (< {DUST}, poeira) depois da taxa de {fee} sat. "
                "Use uma taxa menor ou um valor maior.")
        txin = CMutableTxIn(COutPoint(lx(txid), vout), nSequence=0xFFFFFFFE if mode == "refund" else 0xFFFFFFFF)
        tx = CMutableTransaction([txin], [CMutableTxOut(value, dest.to_scriptPubKey())], nVersion=2,
                                 nLockTime=locktime if mode == "refund" else 0)
        digest = SignatureHash(script, tx, 0, SIGHASH_ALL, amount=sats, sigversion=SIGVERSION_WITNESS_V0)
        sig = btc_sign(priv, digest)
        stack = [sig, preimage, b"\x01", bytes(script)] if mode == "claim" else [sig, b"", bytes(script)]
        tx.wit = CTxWitness([CTxInWitness(CScriptWitness(stack))])
        return tx

    probe = make(sats // 2 if sats // 2 < sats - DUST else 0)
    vsize = probe.get_virtual_size() if hasattr(probe, "get_virtual_size") else math.ceil(probe.get_weight() / 4)
    fee = int(math.ceil(fee_rate * (vsize + 2)))
    final = make(fee)
    return final, fee, vsize


def spend(a, mode):
    btc_init(a)
    priv, kj = load_btc_key(a.key)
    if kj.get("network") != a.network:
        die(f"essa chave e da rede '{kj.get('network')}', mas voce pediu '{a.network}'.")
    script = parse_script(a.script)
    hashlock, rec_pub, refund_pub, locktime = extract_params(script)
    mine = btc_pub_hex(priv)
    preimage = b""
    if mode == "claim":
        if mine != rec_pub:
            die("sua chave nao e a do DESTINATARIO deste HTLC; so ele pode resgatar com o segredo.")
        if not is_hex(a.preimage, None) or hashlib.sha256(bytes.fromhex(a.preimage)).hexdigest() != hashlock:
            die("o preimage nao confere com o hashlock deste HTLC.")
        preimage = bytes.fromhex(a.preimage)
    else:
        if mine != refund_pub:
            die("sua chave nao e a de DEVOLUCAO deste HTLC; so quem travou pode pedir de volta.")
        now = int(time.time())
        if locktime >= LOCKTIME_THRESHOLD and now < locktime:
            print(f"AVISO: o prazo ({fmt_locktime(locktime)}) ainda nao passou. A rede vai recusar a "
                  "transacao ate la (e ate o tempo mediano dos blocos passar do prazo, ~1h depois).")
    from bitcointx.wallet import CCoinAddress
    try:
        dest = CCoinAddress(a.to)
    except Exception:
        die("endereco de destino Bitcoin invalido para a rede escolhida.")
    utxo = get_utxo(a, script)
    tx, fee, vsize = build_spend(script, utxo, dest, priv, mode, preimage, locktime, a.fee_rate)
    verify_btc(script, tx, utxo[2], locktime)
    raw = tx.serialize().hex()
    print(f"Transacao de {'RESGATE' if mode == 'claim' else 'DEVOLUCAO'} pronta ({vsize} vbytes, taxa {fee} sat, "
          f"{a.fee_rate} sat/vB)")
    print(f"Saida: {utxo[2] - fee} sat para {dest}")
    print(f"txid: {tx.GetTxid()[::-1].hex() if hasattr(tx, 'GetTxid') else tx.GetHash()[::-1].hex()}")
    print(f"\n{raw}\n")
    if a.broadcast:
        r = esplora(a, "/tx", raw)
        print(f"Transmitida! txid: {r}")
    else:
        print("Nao transmiti. Para enviar: repita com --broadcast, ou cole o hex em um site de 'broadcast' "
              "(ex.: blockstream.info/tx/push).")


def check_cltv(tx, locktime):
    """Regras do BIP65 (OP_CHECKLOCKTIMEVERIFY). O interpretador da biblioteca NAO implementa CLTV,
    entao esta parte e conferida aqui, com as mesmas regras do consenso do Bitcoin."""
    if tx.vin[0].nSequence == 0xFFFFFFFF:
        return "sequence final desativa o prazo (CLTV)"
    if (tx.nLockTime < LOCKTIME_THRESHOLD) != (locktime < LOCKTIME_THRESHOLD):
        return "nLockTime e prazo do script sao de tipos diferentes (altura x tempo)"
    if locktime > tx.nLockTime:
        return "nLockTime da transacao e menor que o prazo do script"
    return None


def verify_btc(script, tx, sats, locktime):
    """Roda o interpretador de scripts do Bitcoin (assinatura, hash, ramos) + a regra do prazo, antes de enviar."""
    from bitcointx.core.script import CScript
    from bitcointx.core.scripteval import (SCRIPT_VERIFY_DERSIG, SCRIPT_VERIFY_LOW_S,
                                           SCRIPT_VERIFY_MINIMALIF, SCRIPT_VERIFY_NULLFAIL, SCRIPT_VERIFY_P2SH,
                                           SCRIPT_VERIFY_WITNESS, VerifyScript)
    spk = htlc_address(script).to_scriptPubKey()
    flags = {SCRIPT_VERIFY_P2SH, SCRIPT_VERIFY_WITNESS, SCRIPT_VERIFY_DERSIG,
             SCRIPT_VERIFY_LOW_S, SCRIPT_VERIFY_MINIMALIF, SCRIPT_VERIFY_NULLFAIL}
    try:
        VerifyScript(CScript(b""), spk, tx, 0, flags=flags, amount=sats, witness=tx.wit.vtxinwit[0].scriptWitness)
    except ImportError:
        print("AVISO: verificacao local do script indisponivel (falta a libsecp256k1 neste computador). "
              "A transacao foi montada, mas NAO foi testada localmente. Se puder, valide antes na testnet.")
    except Exception as e:  # noqa: BLE001
        die(f"a transacao NAO passou na verificacao local de script ({e}). Nao vou emitir.")
    if len(tx.wit.vtxinwit[0].scriptWitness.stack) == 3:          # ramo de devolucao
        err = check_cltv(tx, locktime)
        if err:
            die(f"a devolucao nao cumpre o prazo: {err}. Nao vou emitir.")


def cmd_btc_claim(a):
    spend(a, "claim")


def cmd_btc_refund(a):
    spend(a, "refund")


def cmd_btc_status(a):
    btc_init(a)
    script = parse_script(a.script)
    hashlock, rec, ref, lt = extract_params(script)
    addr = htlc_address(script)
    print(f"Endereco HTLC: {addr}\nhashlock: {hashlock}\ndestinatario: {rec}\ndevolucao: {ref}")
    print(f"prazo: {fmt_locktime(lt)}" + (f"  (faltam {(lt - int(time.time())) // 60} min)"
                                         if lt >= LOCKTIME_THRESHOLD and lt > time.time() else
                                         "  (JA PASSOU: quem travou ja pode pedir de volta)" if lt >= LOCKTIME_THRESHOLD else ""))
    for u in esplora(a, f"/address/{addr}/utxo"):
        st = u.get("status", {})
        print(f"  saida {u['txid']}:{u['vout']}  {u['value']} sat  "
              f"{'confirmada no bloco ' + str(st.get('block_height')) if st.get('confirmed') else 'NAO confirmada'}")


def cmd_btc_find_preimage(a):
    """Procura no Bitcoin a transacao que gastou o HTLC e le o segredo revelado na testemunha."""
    btc_init(a)
    script = parse_script(a.script)
    hashlock, *_ = extract_params(script)
    addr = str(htlc_address(script))
    for t in esplora(a, f"/address/{addr}/txs"):
        for vin in t.get("vin", []):
            w = vin.get("witness") or []
            if (vin.get("prevout") or {}).get("scriptpubkey_address") == addr and len(w) == 4 and is_hex(w[1]):
                if hashlib.sha256(bytes.fromhex(w[1])).hexdigest() == hashlock:
                    print(f"PREIMAGE ENCONTRADO (revelado na tx {t['txid']}):\n{w[1]}")
                    print("Use-o agora:  python swap.py mnc-claim ...  (antes do prazo!)")
                    return
    print("Ainda nao foi revelado (o HTLC nao foi resgatado, ou a transacao ainda nao confirmou).")


# ----------------------------------------------------------------------------
# MiniCoin
# ----------------------------------------------------------------------------
def fmt(units):
    return f"{Decimal(units) / COIN:.8f} {TICKER}"


def parse_amount(text):
    try:
        v = Decimal(text) * COIN
    except InvalidOperation:
        die(f"valor invalido: {text}")
    if v != v.to_integral_value() or v <= 0:
        die("use ate 8 casas decimais e valor positivo.")
    return int(v)


def node_call(a, path, data=None):
    body = None if data is None else json.dumps(data).encode()
    req = urlrequest.Request(a.node.rstrip("/") + path, data=body, headers={"Content-Type": "application/json"})
    try:
        with urlrequest.urlopen(req, timeout=10) as r:
            return json.loads(r.read().decode())
    except HTTPError as e:
        try:
            return json.loads(e.read().decode())
        except ValueError:
            die(f"no respondeu {e.code}")
    except OSError as e:
        die(f"nao consegui falar com o no {a.node}: {e}")


def load_mnc_signer(a):
    """Retorna (chave Ed25519, pubkey hex, endereco). Aceita wallet.json ou arquivo .wallet criptografado."""
    path = a.wallet
    if not os.path.exists(path):
        die(f"carteira {path} nao encontrada.")
    if path.lower().endswith(".json"):
        with open(path, encoding="utf-8") as f:
            w = json.load(f)
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(w["private_key"]))
    else:
        try:
            from minicoin_wallet import Wallet
        except ImportError as e:
            die(f"para abrir carteira criptografada, deixe minicoin_wallet.py na mesma pasta ({e}).")
        pw = os.environ.get("MINICOIN_PASSWORD") or getpass.getpass("Senha da carteira: ")
        try:
            wal = Wallet.open(path, pw)
        except Exception:  # noqa: BLE001
            die("senha incorreta ou arquivo de carteira invalido.")
        key = wal.key(a.index)
    pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return key, pub, addr_from_pub(pub)


def send_mnc(a, key, pub, addr, kind, to, amount, fee, **extra):
    nonce = node_call(a, "/address/" + addr)["next_nonce"]
    body = {"from": addr, "to": to, "amount": amount, "fee": fee, "nonce": nonce, "type": kind, **extra}
    tx = {**body, "pubkey": pub, "sig": key.sign(tx_message(body)).hex()}
    r = node_call(a, "/tx", tx)
    if not r.get("ok"):
        die(f"o no recusou: {r.get('error')}")
    return r["txid"]


def need_htlc(a, lid):
    if not (is_hex(lid, 32)):
        die("id do HTLC invalido (64 hex).")
    h = node_call(a, "/htlc/" + lid)
    if "error" in h:
        die(h["error"])
    return h


def cmd_mnc_lock(a):
    key, pub, addr = load_mnc_signer(a)
    if not ADDR_RE.match(a.to):
        die("endereco de destino invalido (mc + 40 hex).")
    if not is_hex(a.hashlock, 32):
        die("hashlock deve ter 64 hex.")
    amount, fee = parse_amount(a.amount), parse_amount(a.fee)
    blocks = a.blocks if a.blocks else int(a.hours * 3600 / a.block_time)
    if blocks < 30:
        die("prazo curto demais (menos de 30 blocos): a outra parte nao teria tempo de resgatar.")
    info = node_call(a, "/info")
    timeout = info["length"] + blocks
    if node_call(a, "/address/" + addr)["available"] < amount + fee:
        die("saldo insuficiente.")
    lid = send_mnc(a, key, pub, addr, "htlc_lock", a.to, amount, fee, hashlock=a.hashlock, timeout=timeout)
    print(f"Bloqueio enviado: {fmt(amount)} para {a.to}")
    print(f"ID do HTLC (lock id): {lid}")
    print(f"Prazo: altura {timeout}  (~{blocks * info.get('target_block_time', 10) / 3600:.1f} h, "
          "o tempo real depende da velocidade de mineracao)")
    print("Depois que o bloco confirmar, mande o ID e o prazo para a outra parte.")


def cmd_mnc_claim(a):
    key, pub, addr = load_mnc_signer(a)
    h = need_htlc(a, a.lock)
    if h["state"] != "open":
        die(f"HTLC ja esta '{h['state']}'.")
    if h["to"] != addr:
        die("este HTLC nao e destinado ao seu endereco.")
    if not is_hex(a.preimage) or hashlib.sha256(bytes.fromhex(a.preimage)).hexdigest() != h["hashlock"]:
        die("o preimage nao confere com o hashlock.")
    if h["blocks_left"] <= 0:
        die("o prazo ja passou; so quem bloqueou pode pedir devolucao.")
    fee = parse_amount(a.fee)
    if fee > h["amount"]:
        die("taxa maior que o valor.")
    txid = send_mnc(a, key, pub, addr, "htlc_claim", addr, h["amount"], fee, lock=a.lock, preimage=a.preimage)
    print(f"Resgate enviado: {fmt(h['amount'] - fee)} para {addr}\nID: {txid}")
    if h["blocks_left"] < 10:
        print(f"AVISO: faltam so {h['blocks_left']} blocos para o prazo!")


def cmd_mnc_refund(a):
    key, pub, addr = load_mnc_signer(a)
    h = need_htlc(a, a.lock)
    if h["state"] != "open":
        die(f"HTLC ja esta '{h['state']}'.")
    if h["sender"] != addr:
        die("so quem bloqueou pode pedir devolucao.")
    if h["blocks_left"] > 0:
        die(f"o prazo ainda nao passou: faltam {h['blocks_left']} blocos.")
    fee = parse_amount(a.fee)
    if fee > h["amount"]:
        die("taxa maior que o valor.")
    txid = send_mnc(a, key, pub, addr, "htlc_refund", addr, h["amount"], fee, lock=a.lock)
    print(f"Devolucao enviada: {fmt(h['amount'] - fee)} de volta para {addr}\nID: {txid}")


def cmd_mnc_status(a):
    h = need_htlc(a, a.lock)
    print(f"HTLC {h['id']}\n  estado:   {h['state']}\n  de:       {h['sender']}\n  para:     {h['to']}")
    print(f"  valor:    {fmt(h['amount'])}\n  hashlock: {h['hashlock']}")
    print(f"  prazo:    altura {h['timeout']}  (altura atual {h['next_height']}, faltam {max(h['blocks_left'], 0)} blocos)")
    pre = h.get("preimage") or h.get("pending_preimage")
    if pre:
        print(f"  PREIMAGE REVELADO: {pre}" + ("  (ainda pendente, nao minerado)" if not h.get("preimage") else ""))


# ----------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Troca atomica MiniCoin <-> Bitcoin (HTLC). Leia o LEIA-ME-SWAP.md.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    net = argparse.ArgumentParser(add_help=False)
    net.add_argument("--network", choices=["testnet", "mainnet"], default="testnet")
    net.add_argument("--eu-entendo-os-riscos", action="store_true", help="necessario para usar a mainnet")
    net.add_argument("--esplora", help="URL de outro servico esplora (padrao: blockstream.info)")
    mnc = argparse.ArgumentParser(add_help=False)
    mnc.add_argument("--node", default="http://localhost:5000")
    mnc.add_argument("--wallet", default="wallet.json", help="wallet.json ou arquivo .wallet da carteira grafica")
    mnc.add_argument("--index", type=int, default=0, help="endereco da carteira .wallet a usar (0 = primeiro)")

    p = sub.add_parser("new-secret", help="gera segredo + hashlock (so o iniciador)")
    p.add_argument("--file", default="swap_secret.json"); p.set_defaults(fn=cmd_new_secret)

    p = sub.add_parser("btc-newkey", parents=[net], help="gera uma chave Bitcoin (secp256k1) para a troca")
    p.add_argument("--file", default="btc_key.json"); p.set_defaults(fn=cmd_btc_newkey)

    p = sub.add_parser("btc-htlc", parents=[net], help="calcula o endereco HTLC no Bitcoin")
    p.add_argument("--hashlock", required=True)
    p.add_argument("--recipient-pub", required=True, help="chave publica de quem vai RESGATAR com o segredo")
    p.add_argument("--refund-pub", required=True, help="chave publica de quem trava (pode pedir de volta no prazo)")
    p.add_argument("--locktime", type=int, required=True, help="prazo em unix time (ex.: agora + 12h)")
    p.set_defaults(fn=cmd_btc_htlc)

    for name, fn, h in (("btc-claim", cmd_btc_claim, "resgata o Bitcoin com o segredo"),
                        ("btc-refund", cmd_btc_refund, "pede o Bitcoin de volta depois do prazo")):
        p = sub.add_parser(name, parents=[net], help=h)
        p.add_argument("--script", required=True, help="script do HTLC (hex), de btc-htlc")
        p.add_argument("--key", default="btc_key.json")
        p.add_argument("--to", required=True, help="endereco Bitcoin que vai receber")
        p.add_argument("--utxo", help="txid:vout:satoshis (senão busca automaticamente)")
        p.add_argument("--fee-rate", type=float, default=5.0, help="sat/vbyte (padrao 5)")
        p.add_argument("--broadcast", action="store_true", help="transmite a transacao")
        if name == "btc-claim":
            p.add_argument("--preimage", required=True)
        p.set_defaults(fn=fn)

    p = sub.add_parser("btc-status", parents=[net], help="mostra o HTLC e as saidas no Bitcoin")
    p.add_argument("--script", required=True); p.set_defaults(fn=cmd_btc_status)
    p = sub.add_parser("btc-find-preimage", parents=[net], help="le o segredo revelado no Bitcoin")
    p.add_argument("--script", required=True); p.set_defaults(fn=cmd_btc_find_preimage)

    p = sub.add_parser("mnc-lock", parents=[mnc], help="trava MNC em HTLC")
    p.add_argument("--to", required=True); p.add_argument("--amount", required=True)
    p.add_argument("--hashlock", required=True)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--blocks", type=int); g.add_argument("--hours", type=float)
    p.add_argument("--block-time", type=float, default=10.0, help="segundos por bloco usados na conversao de --hours")
    p.add_argument("--fee", default="0.0001"); p.set_defaults(fn=cmd_mnc_lock)

    p = sub.add_parser("mnc-claim", parents=[mnc], help="resgata MNC com o segredo")
    p.add_argument("--lock", required=True); p.add_argument("--preimage", required=True)
    p.add_argument("--fee", default="0.0001"); p.set_defaults(fn=cmd_mnc_claim)
    p = sub.add_parser("mnc-refund", parents=[mnc], help="pede MNC de volta depois do prazo")
    p.add_argument("--lock", required=True); p.add_argument("--fee", default="0.0001"); p.set_defaults(fn=cmd_mnc_refund)
    p = sub.add_parser("mnc-status", parents=[mnc], help="mostra o HTLC na MiniCoin (e o segredo, se revelado)")
    p.add_argument("--lock", required=True); p.set_defaults(fn=cmd_mnc_status)

    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
