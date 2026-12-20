#!/usr/bin/env python3
"""
MiniCoin Wallet - carteira desktop (estilo Electrum) para a MiniCoin (MNC).

  - Seed de 24 palavras (BIP39) para backup e restauracao
  - Arquivo da carteira criptografado com senha (scrypt + AES-GCM)
  - Varios enderecos derivados da mesma seed
  - Abas: Historico, Enviar, Receber (com QR) e Enderecos
  - Conecta a um no MiniCoin (blockchain.py) pelo endereco configurado
  - Importa o wallet.json antigo do wallet.py (para acessar moedas ja mineradas)

Requisitos: Python 3.10+, cryptography, mnemonic, segno (opcional, para o QR).
Para gerar o MiniCoin.exe no Windows, rode build_exe.bat.
"""
import base64
import hashlib
import hmac
import json
import os
import queue
import secrets
import sys
import threading
import webbrowser
import tkinter as tk
from decimal import Decimal, InvalidOperation
from tkinter import filedialog, messagebox, simpledialog, ttk
from urllib import request as urlrequest
from urllib.error import HTTPError

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from mnemonic import Mnemonic

from blockchain import ADDR_RE, COIN, TICKER, addr_from_pub, tx_id, tx_message

try:
    import segno
except ImportError:  # o QR e opcional
    segno = None

APP = "MiniCoin Wallet"
VERSION = "1.0"
DEFAULT_NODE = "http://localhost:5000"
DEFAULT_FEE = 10_000                      # 0,0001 MNC
GAP = 5                                   # enderecos vazios seguidos antes de parar a busca
KDF_N = 2 ** 15
AAD = b"minicoin-wallet-v1"
ICON_B64 = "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"

LIGHT = dict(bg="#f4f3ef", surface="#ffffff", fg="#1b1a17", muted="#6a665d", line="#d9d5ca",
             accent="#a8660b", accent_fg="#ffffff", sel="#f1e2bf", ok="#15803d", err="#b42318")
DARK = dict(bg="#13120f", surface="#1c1b17", fg="#f0eee8", muted="#a09b8e", line="#35322a",
            accent="#f0b429", accent_fg="#1b1405", sel="#3a3015", ok="#4ade80", err="#f87171")


# ----------------------------------------------------------------------------
# Utilitarios
# ----------------------------------------------------------------------------
def fmt(units):
    s = f"{Decimal(units) / COIN:.8f}".rstrip("0").rstrip(".")
    return s or "0"


def short(s, n=10):
    return s if len(s) <= 2 * n + 3 else f"{s[:n]}...{s[-n:]}"


def parse_amount(text):
    try:
        v = Decimal(text.strip().replace(",", ".")) * COIN
    except InvalidOperation:
        raise ValueError("Valor inválido.")
    if not v.is_finite() or v < 0:
        raise ValueError("Valor inválido.")
    if v != v.to_integral_value():
        raise ValueError("Use no máximo 8 casas decimais.")
    return int(v)


def app_dir():
    base = os.environ.get("APPDATA") or os.path.join(os.path.expanduser("~"), ".config")
    d = os.path.join(base, "MiniCoin")
    os.makedirs(os.path.join(d, "wallets"), exist_ok=True)
    return d


def api(node, path, data=None, timeout=6):
    body = None if data is None else json.dumps(data).encode()
    req = urlrequest.Request(node.rstrip("/") + path, data=body, headers={"Content-Type": "application/json"})
    try:
        with urlrequest.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode())
    except HTTPError as e:
        try:
            return json.loads(e.read().decode())
        except Exception:
            raise RuntimeError(f"o nó respondeu HTTP {e.code}")
    except Exception as e:
        raise RuntimeError(f"sem conexão com {node}") from e


# ----------------------------------------------------------------------------
# Carteira (criptografada em disco)
# ----------------------------------------------------------------------------
class WrongPassword(Exception):
    pass


def _derive(password, salt, n=KDF_N, r=8, p=1):
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(password.encode("utf-8"))


def encrypt_blob(payload, password):
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = AESGCM(_derive(password, salt)).encrypt(nonce, json.dumps(payload).encode(), AAD)
    return {"app": "minicoin-wallet", "version": 1, "kdf": "scrypt", "n": KDF_N, "r": 8, "p": 1,
            "salt": salt.hex(), "nonce": nonce.hex(), "ct": ct.hex()}


def decrypt_blob(blob, password):
    if blob.get("app") != "minicoin-wallet" or not (2 ** 10 <= blob["n"] <= 2 ** 17):
        raise ValueError("arquivo de carteira inválido")
    key = _derive(password, bytes.fromhex(blob["salt"]), blob["n"], blob["r"], blob["p"])
    try:
        return json.loads(AESGCM(key).decrypt(bytes.fromhex(blob["nonce"]), bytes.fromhex(blob["ct"]), AAD))
    except InvalidTag:
        raise WrongPassword()


class Wallet:
    """kind='seed': 32 bytes de entropia (24 palavras), enderecos derivados.
       kind='single': uma unica chave privada importada do wallet.json."""

    def __init__(self, kind, secret, count, path, password):
        self.kind, self.secret, self.count = kind, secret, count
        self.path, self.password = path, password
        self.lock = threading.Lock()
        self._refresh_addrs()

    def key(self, i=0):
        if self.kind == "single":
            return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.secret))
        seed = hashlib.sha256(b"minicoin-hd-v1" + bytes.fromhex(self.secret) + i.to_bytes(4, "big")).digest()
        return Ed25519PrivateKey.from_private_bytes(seed)

    def pub_hex(self, i=0):
        return self.key(i).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    def _refresh_addrs(self):
        self._addrs = [addr_from_pub(self.pub_hex(i)) for i in range(self.count)]

    def addresses(self):
        return list(self._addrs)

    def address_at(self, i):
        return addr_from_pub(self.pub_hex(i))

    def set_count(self, n):
        with self.lock:
            self.count = n
            self._refresh_addrs()
            self.save()

    def add_address(self):
        if self.kind != "seed":
            return False
        self.set_count(self.count + 1)
        return True

    def mnemonic(self):
        return Mnemonic("english").to_mnemonic(bytes.fromhex(self.secret))

    def save(self):
        blob = encrypt_blob({"kind": self.kind, "secret": self.secret, "count": self.count}, self.password)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(blob, f)
        os.replace(tmp, self.path)

    @classmethod
    def open(cls, path, password):
        with open(path, encoding="utf-8") as f:
            p = decrypt_blob(json.load(f), password)
        return cls(p["kind"], p["secret"], p["count"], path, password)

    @classmethod
    def from_mnemonic(cls, words, path, password):
        m = Mnemonic("english")
        words = " ".join(words.lower().split())
        if len(words.split()) != 24:
            raise ValueError("A seed da MiniCoin tem 24 palavras.")
        if not m.check(words):
            raise ValueError("Seed inválida: confira as palavras e a ordem.")
        return cls("seed", bytes(m.to_entropy(words)).hex(), 1, path, password)

    def sign_tx(self, idx, to, amount, fee, nonce):
        pub = self.pub_hex(idx)
        body = {"from": addr_from_pub(pub), "to": to, "amount": amount, "fee": fee, "nonce": nonce}
        return {**body, "pubkey": pub, "sig": self.key(idx).sign(tx_message(body)).hex()}


# ----------------------------------------------------------------------------
# Interface
# ----------------------------------------------------------------------------
class App:
    def __init__(self, root):
        self.root = root
        self.cfg_path = os.path.join(app_dir(), "config.json")
        self.cfg = self._load_cfg()
        self.node = self.cfg.get("node", DEFAULT_NODE)
        self.dark = self.cfg.get("theme") == "dark"
        self.wallet, self.snap = None, None
        self.q = queue.Queue()
        self.stop, self.wake = None, None
        root.title(APP)
        root.geometry("900x600")
        root.minsize(760, 500)
        try:
            root.iconphoto(True, tk.PhotoImage(data=ICON_B64))
        except Exception:
            pass
        self.style = ttk.Style()
        self.style.theme_use("clam")
        self.build_menu()
        self.build_ui()
        self.apply_theme()
        root.bind("<F5>", lambda e: self.refresh_now())
        root.protocol("WM_DELETE_WINDOW", self.quit)
        root.after(200, self.drain)
        root.after(300, self.startup)

    # --- configuracao -------------------------------------------------------
    def _load_cfg(self):
        try:
            with open(self.cfg_path, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}

    def save_cfg(self):
        try:
            with open(self.cfg_path, "w", encoding="utf-8") as f:
                json.dump(self.cfg, f)
        except OSError:
            pass

    # --- tema ---------------------------------------------------------------
    def apply_theme(self):
        p = self.pal = DARK if self.dark else LIGHT
        s, r = self.style, self.root
        r.configure(bg=p["bg"])
        s.configure(".", background=p["bg"], foreground=p["fg"], fieldbackground=p["surface"],
                    bordercolor=p["line"], lightcolor=p["bg"], darkcolor=p["bg"], troughcolor=p["surface"],
                    font=("Segoe UI", 10))
        s.configure("TFrame", background=p["bg"])
        s.configure("Card.TFrame", background=p["surface"])
        s.configure("TLabel", background=p["bg"], foreground=p["fg"])
        s.configure("Muted.TLabel", foreground=p["muted"])
        s.configure("Balance.TLabel", font=("Segoe UI", 24, "bold"))
        s.configure("Head.TLabel", font=("Segoe UI", 11, "bold"))
        s.configure("Status.TLabel", background=p["surface"])
        s.configure("TNotebook", background=p["bg"], bordercolor=p["line"])
        s.configure("TNotebook.Tab", background=p["bg"], foreground=p["muted"], padding=(18, 8))
        s.map("TNotebook.Tab", background=[("selected", p["surface"])], foreground=[("selected", p["accent"])])
        s.configure("Treeview", background=p["surface"], fieldbackground=p["surface"], foreground=p["fg"],
                    rowheight=28, bordercolor=p["line"])
        s.configure("Treeview.Heading", background=p["bg"], foreground=p["muted"], relief="flat",
                    font=("Segoe UI", 9, "bold"))
        s.map("Treeview", background=[("selected", p["sel"])], foreground=[("selected", p["fg"])])
        s.configure("TButton", background=p["surface"], foreground=p["fg"], padding=(14, 7), bordercolor=p["line"])
        s.map("TButton", background=[("active", p["sel"])])
        s.configure("Accent.TButton", background=p["accent"], foreground=p["accent_fg"], font=("Segoe UI", 10, "bold"))
        s.map("Accent.TButton", background=[("active", p["accent"])], foreground=[("active", p["accent_fg"])])
        s.configure("TEntry", fieldbackground=p["surface"], foreground=p["fg"], insertcolor=p["fg"], padding=6)
        s.configure("TCombobox", fieldbackground=p["surface"], foreground=p["fg"], background=p["surface"],
                    arrowcolor=p["fg"], padding=6)
        s.map("TCombobox", fieldbackground=[("readonly", p["surface"])], foreground=[("readonly", p["fg"])])
        r.option_add("*TCombobox*Listbox.background", p["surface"])
        r.option_add("*TCombobox*Listbox.foreground", p["fg"])
        r.option_add("*TCombobox*Listbox.selectBackground", p["sel"])
        r.option_add("*TCombobox*Listbox.selectForeground", p["fg"])
        for tree in (self.hist, self.addr_tree):
            tree.tag_configure("recv", foreground=p["ok"])
            tree.tag_configure("sent", foreground=p["err"])
            tree.tag_configure("pend", foreground=p["muted"])
        self.status_bar.configure(style="Card.TFrame")
        self.theme_var.set(self.dark)

    def toggle_theme(self):
        self.dark = self.theme_var.get()
        self.cfg["theme"] = "dark" if self.dark else "light"
        self.save_cfg()
        self.apply_theme()
        if self.wallet:
            self.draw_qr()

    # --- menus --------------------------------------------------------------
    def build_menu(self):
        mb = tk.Menu(self.root)
        m = tk.Menu(mb, tearoff=0)
        m.add_command(label="Nova carteira...", command=self.create_wallet)
        m.add_command(label="Restaurar a partir da seed...", command=self.restore_wallet)
        m.add_command(label="Importar wallet.json (do wallet.py)...", command=self.import_json)
        m.add_command(label="Abrir carteira...", command=self.open_dialog)
        m.add_separator()
        m.add_command(label="Backup (seed ou chave privada)...", command=self.backup)
        m.add_command(label="Alterar senha...", command=self.change_password)
        m.add_separator()
        m.add_command(label="Sair", command=self.quit)
        mb.add_cascade(label="Carteira", menu=m)
        t = tk.Menu(mb, tearoff=0)
        t.add_command(label="Servidor (nó)...", command=self.set_node)
        t.add_command(label="Abrir explorador de blocos", command=lambda: webbrowser.open(self.node))
        t.add_command(label="Atualizar agora (F5)", command=self.refresh_now)
        self.theme_var = tk.BooleanVar(value=self.dark)
        t.add_checkbutton(label="Tema escuro", variable=self.theme_var, command=self.toggle_theme)
        mb.add_cascade(label="Ferramentas", menu=t)
        h = tk.Menu(mb, tearoff=0)
        h.add_command(label="Sobre", command=lambda: messagebox.showinfo(
            APP, f"{APP} {VERSION}\nCarteira da MiniCoin ({TICKER}).\n\nProjeto educacional e experimental."))
        mb.add_cascade(label="Ajuda", menu=h)
        self.root.config(menu=mb)

    # --- widgets ------------------------------------------------------------
    def build_ui(self):
        r = self.root
        head = ttk.Frame(r)
        head.pack(fill="x", padx=20, pady=(16, 6))
        ttk.Label(head, text="Saldo", style="Muted.TLabel").pack(anchor="w")
        self.bal_var = tk.StringVar(value="—")
        ttk.Label(head, textvariable=self.bal_var, style="Balance.TLabel").pack(anchor="w")
        self.sub_var = tk.StringVar(value="Nenhuma carteira aberta")
        ttk.Label(head, textvariable=self.sub_var, style="Muted.TLabel").pack(anchor="w")

        self.nb = ttk.Notebook(r)
        self.nb.pack(fill="both", expand=True, padx=20, pady=8)
        self.build_history()
        self.build_send()
        self.build_receive()
        self.build_addresses()

        self.status_bar = ttk.Frame(r)
        self.status_bar.pack(fill="x", side="bottom")
        self.status_var = tk.StringVar(value="Sem carteira")
        self.status_lbl = ttk.Label(self.status_bar, textvariable=self.status_var, style="Status.TLabel", padding=(20, 6))
        self.status_lbl.pack(side="left")

    def _tree(self, parent, cols, widths):
        frame = ttk.Frame(parent)
        tree = ttk.Treeview(frame, columns=[c[0] for c in cols], show="headings", selectmode="browse")
        for (cid, title), w in zip(cols, widths):
            tree.heading(cid, text=title)
            tree.column(cid, width=w, anchor="w", stretch=(cid in ("contra", "address")))
        sb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        return frame, tree

    def build_history(self):
        tab = ttk.Frame(self.nb, padding=10)
        self.nb.add(tab, text="Histórico")
        frame, self.hist = self._tree(tab, [("estado", "Estado"), ("tipo", "Tipo"), ("valor", "Valor"),
                                            ("taxa", "Taxa"), ("contra", "Endereço"), ("txid", "ID")],
                                      [110, 100, 130, 80, 280, 150])
        frame.pack(fill="both", expand=True)
        self.hist.bind("<Double-1>", self.show_tx)
        self.hist_rows = {}

    def build_send(self):
        tab = ttk.Frame(self.nb, padding=24)
        self.nb.add(tab, text="Enviar")
        tab.columnconfigure(1, weight=1)
        self.to_var, self.amount_var = tk.StringVar(), tk.StringVar()
        self.fee_var = tk.StringVar(value=fmt(DEFAULT_FEE))
        ttk.Label(tab, text="Pagar de").grid(row=0, column=0, sticky="w", pady=8, padx=(0, 16))
        self.from_box = ttk.Combobox(tab, state="readonly")
        self.from_box.grid(row=0, column=1, columnspan=2, sticky="ew")
        ttk.Label(tab, text="Pagar para").grid(row=1, column=0, sticky="w", pady=8)
        ttk.Entry(tab, textvariable=self.to_var).grid(row=1, column=1, columnspan=2, sticky="ew")
        ttk.Label(tab, text=f"Valor ({TICKER})").grid(row=2, column=0, sticky="w", pady=8)
        ttk.Entry(tab, textvariable=self.amount_var, width=22).grid(row=2, column=1, sticky="w")
        ttk.Button(tab, text="Máx", command=self.fill_max).grid(row=2, column=2, sticky="w", padx=8)
        ttk.Label(tab, text=f"Taxa ({TICKER})").grid(row=3, column=0, sticky="w", pady=8)
        ttk.Entry(tab, textvariable=self.fee_var, width=22).grid(row=3, column=1, sticky="w")
        ttk.Label(tab, text="A taxa vai para quem minerar o bloco. A transação só vale depois de entrar em um bloco.",
                  style="Muted.TLabel").grid(row=4, column=0, columnspan=3, sticky="w", pady=(4, 16))
        ttk.Button(tab, text="Enviar", style="Accent.TButton", command=self.do_send).grid(row=5, column=0, sticky="w")

    def build_receive(self):
        tab = ttk.Frame(self.nb, padding=24)
        self.nb.add(tab, text="Receber")
        ttk.Label(tab, text="Seu endereço para receber", style="Head.TLabel").pack(anchor="w")
        row = ttk.Frame(tab)
        row.pack(fill="x", pady=10)
        self.recv_box = ttk.Combobox(row, state="readonly", font=("Consolas", 10))
        self.recv_box.pack(side="left", fill="x", expand=True)
        self.recv_box.bind("<<ComboboxSelected>>", lambda e: self.draw_qr())
        ttk.Button(row, text="Copiar", command=self.copy_addr).pack(side="left", padx=(8, 0))
        self.new_addr_btn = ttk.Button(row, text="Novo endereço", command=self.new_address)
        self.new_addr_btn.pack(side="left", padx=(8, 0))
        self.qr = tk.Canvas(tab, width=200, height=200, highlightthickness=0, bg="white")
        self.qr.pack(anchor="w", pady=8)
        ttk.Label(tab, text="Envie apenas MiniCoin (MNC) para este endereço.", style="Muted.TLabel").pack(anchor="w")

    def build_addresses(self):
        tab = ttk.Frame(self.nb, padding=10)
        self.nb.add(tab, text="Endereços")
        frame, self.addr_tree = self._tree(tab, [("address", "Endereço"), ("saldo", "Saldo"), ("ntx", "Transações")],
                                           [460, 140, 100])
        frame.pack(fill="both", expand=True)
        self.addr_tree.bind("<Double-1>", self.addr_to_receive)

    # --- fila de eventos (thread de rede -> interface) ----------------------
    def drain(self):
        try:
            while True:
                item = self.q.get_nowait()
                try:
                    if item[0] == "call":
                        item[1]()
                    elif item[1] is self.wallet:
                        self.on_snapshot(item[2]) if item[0] == "snap" else self.on_offline(item[2])
                except Exception as e:
                    print("erro na interface:", e, file=sys.stderr)
        except queue.Empty:
            pass
        self.root.after(200, self.drain)

    def poll_loop(self, wallet, stop, wake):
        while not stop.is_set():
            try:
                self.q.put(("snap", wallet, self.fetch_snapshot(wallet)))
            except Exception as e:
                self.q.put(("off", wallet, str(e)))
            wake.wait(5)
            wake.clear()

    def fetch_snapshot(self, wallet):
        node = self.node
        info = api(node, "/info")
        found, i, unused_run, max_used = {}, 0, 0, -1
        # procura enderecos usados; para depois de GAP enderecos vazios seguidos
        while i < wallet.count or (wallet.kind == "seed" and unused_run < GAP and i < 200):
            a = wallet.address_at(i)
            r = api(node, "/address/" + a)
            if "balance" not in r:
                raise RuntimeError("resposta inesperada do nó")
            found[a] = r
            if r["history"] or r["pending"] or r["balance"]:
                max_used, unused_run = i, 0
            else:
                unused_run += 1
            i += 1
        if wallet.kind == "seed" and max_used + 2 > wallet.count:
            wallet.set_count(max_used + 2)            # mostra o ultimo usado + um novo
        order = wallet.addresses()
        return {"info": info, "addrs": {a: found[a] for a in order}, "order": order, "node": node}

    def refresh_now(self):
        if self.wake:
            self.wake.set()

    # --- atualizacao da tela ------------------------------------------------
    def on_offline(self, msg):
        self.status_var.set(f"●  Sem conexão: {msg}")
        self.status_lbl.configure(foreground=self.pal["err"])

    def on_snapshot(self, snap):
        self.snap = snap
        p, info = self.pal, snap["info"]
        self.status_var.set(f"●  Conectado a {snap['node']}  |  altura {info['height']}  |  "
                            f"dificuldade {info['difficulty']:g}  |  {len(info['peers'])} peers")
        self.status_lbl.configure(foreground=p["ok"])
        total = sum(a["balance"] for a in snap["addrs"].values())
        avail = sum(a["available"] for a in snap["addrs"].values())
        self.bal_var.set(f"{fmt(total)} {TICKER}")
        pend = total - avail
        self.sub_var.set(f"{len(snap['order'])} endereço(s)" + (f"  |  {fmt(abs(pend))} em transações pendentes" if pend else ""))
        self.fill_history(snap)
        self.fill_addresses(snap)
        cur = self.from_box.current()
        self.from_box["values"] = [f"{a}   ({fmt(snap['addrs'][a]['available'])} {TICKER})" for a in snap["order"]]
        self.from_box.current(cur if 0 <= cur < len(snap["order"]) else 0)
        self.fill_receive()

    def fill_history(self, snap):
        mine, length, rows = set(snap["order"]), snap["info"]["length"], {}
        for ai in snap["addrs"].values():
            for t in ai["pending"]:
                rows.setdefault(tx_id(t), {**t, "block": None, "txid": tx_id(t)})
            for t in ai["history"]:
                rows[t["txid"]] = t
        ordered = sorted(rows.values(), key=lambda t: (t["block"] is not None, -(t["block"] or 0)))
        self.hist.delete(*self.hist.get_children())
        self.hist_rows = {}
        for t in ordered:
            conf = None if t["block"] is None else length - t["block"]
            estado = "Pendente" if conf is None else (f"{conf} conf." if conf < 6 else "Confirmada")
            kind = t.get("type")
            if kind == "htlc_lock":
                if t["from"] in mine:
                    tipo, valor, contra, tag = "Troca: bloqueio", "-" + fmt(t["amount"]), t["to"], "sent"
                else:
                    tipo, valor, contra, tag = "Troca: a receber (HTLC)", fmt(t["amount"]), t["from"], ""
            elif kind == "htlc_claim":
                tipo, valor, contra, tag = "Troca: resgate", "+" + fmt(t["amount"]), "(HTLC)", "recv"
            elif kind == "htlc_refund":
                tipo, valor, contra, tag = "Troca: devolução", "+" + fmt(t["amount"]), "(HTLC)", "recv"
            elif t["from"] in mine and t["to"] in mine:
                tipo, valor, contra, tag = "Interno", fmt(t["amount"]), t["to"], ""
            elif t["from"] in mine:
                tipo, valor, contra, tag = "Enviado", "-" + fmt(t["amount"]), t["to"], "sent"
            else:
                reward = t["from"] == "COINBASE"
                tipo, valor, tag = ("Recompensa" if reward else "Recebido"), "+" + fmt(t["amount"]), "recv"
                contra = "(mineração)" if reward else t["from"]
            if conf is None:
                tag = "pend"
            iid = self.hist.insert("", "end", values=(estado, tipo, f"{valor} {TICKER}", fmt(t["fee"]) if t["fee"] else "",
                                                      contra, short(t["txid"], 6)), tags=(tag,))
            self.hist_rows[iid] = (t, estado)

    def fill_addresses(self, snap):
        self.addr_tree.delete(*self.addr_tree.get_children())
        for a in snap["order"]:
            ai = snap["addrs"][a]
            self.addr_tree.insert("", "end", values=(a, f"{fmt(ai['balance'])} {TICKER}", len(ai["history"])))

    def fill_receive(self):
        if not self.wallet:
            return
        al = self.wallet.addresses()
        cur = self.recv_box.current()
        self.recv_box["values"] = al
        self.recv_box.current(cur if 0 <= cur < len(al) else 0)
        self.recv_box.configure(width=max(len(a) for a in al) + 2)
        self.new_addr_btn.state(["!disabled"] if self.wallet.kind == "seed" else ["disabled"])
        self.draw_qr()

    def draw_qr(self):
        c = self.qr
        c.delete("all")
        addr = self.recv_box.get()
        if not addr:
            return
        if segno is None:
            c.create_text(100, 100, text="QR indisponível\n(instale a biblioteca segno)", fill="black")
            return
        m = segno.make(addr, error="m").matrix
        pad, n = 2, len(m)
        cell = max(3, 200 // (n + 2 * pad))
        size = (n + 2 * pad) * cell
        c.configure(width=size, height=size)
        for y, row in enumerate(m):
            for x, v in enumerate(row):
                if v:
                    c.create_rectangle((x + pad) * cell, (y + pad) * cell, (x + pad + 1) * cell,
                                       (y + pad + 1) * cell, fill="black", outline="")

    # --- acoes de tela ------------------------------------------------------
    def copy_text(self, text, msg):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.status_var.set(msg)

    def copy_addr(self):
        if self.recv_box.get():
            self.copy_text(self.recv_box.get(), "Endereço copiado.")

    def new_address(self):
        if self.wallet and self.wallet.add_address():
            self.fill_receive()
            self.recv_box.current(len(self.wallet.addresses()) - 1)
            self.draw_qr()
            self.refresh_now()

    def addr_to_receive(self, _e=None):
        sel = self.addr_tree.selection()
        if sel:
            addr = self.addr_tree.item(sel[0], "values")[0]
            self.recv_box.set(addr)
            self.draw_qr()
            self.nb.select(2)

    def show_tx(self, _e=None):
        sel = self.hist.selection()
        if not sel:
            return
        t, estado = self.hist_rows[sel[0]]
        messagebox.showinfo("Transação",
                            f"Estado: {estado}\nBloco: {t['block'] if t['block'] is not None else '-'}\n"
                            f"De: {t['from']}\nPara: {t['to']}\nValor: {fmt(t['amount'])} {TICKER}\n"
                            f"Taxa: {fmt(t['fee'])} {TICKER}\n\nID:\n{t['txid']}")

    def fill_max(self):
        if not self.snap:
            return
        idx = max(0, self.from_box.current())
        try:
            fee = parse_amount(self.fee_var.get())
        except ValueError:
            fee = DEFAULT_FEE
        avail = self.snap["addrs"][self.snap["order"][idx]]["available"]
        self.amount_var.set(fmt(max(0, avail - fee)))

    # --- enviar -------------------------------------------------------------
    def ask_password(self, prompt):
        return simpledialog.askstring(APP, prompt, show="*", parent=self.root)

    def do_send(self):
        if not self.wallet or not self.snap:
            messagebox.showwarning(APP, "Abra uma carteira e aguarde a conexão com o nó.")
            return
        try:
            to = self.to_var.get().strip().lower()
            if not ADDR_RE.match(to):
                raise ValueError("Endereço de destino inválido (esperado: mc + 40 caracteres).")
            amount, fee = parse_amount(self.amount_var.get()), parse_amount(self.fee_var.get())
            if amount <= 0:
                raise ValueError("O valor deve ser maior que zero.")
        except ValueError as e:
            messagebox.showerror(APP, str(e))
            return
        idx = max(0, self.from_box.current())
        frm = self.snap["order"][idx]
        avail = self.snap["addrs"][frm]["available"]
        if avail < amount + fee:
            messagebox.showerror(APP, f"Saldo insuficiente neste endereço.\nDisponível: {fmt(avail)} {TICKER}.")
            return
        if not messagebox.askyesno("Confirmar envio", f"Enviar {fmt(amount)} {TICKER}\npara {to}\n\n"
                                   f"Taxa: {fmt(fee)} {TICKER}\nDe: {frm}"):
            return
        pw = self.ask_password("Digite a senha da carteira para assinar:")
        if pw is None:
            return
        if not hmac.compare_digest(pw.encode(), self.wallet.password.encode()):
            messagebox.showerror(APP, "Senha incorreta.")
            return
        wallet, node = self.wallet, self.node

        def work():
            try:
                nonce = api(node, "/address/" + frm)["next_nonce"]
                res = ("ok", api(node, "/tx", wallet.sign_tx(idx, to, amount, fee, nonce)))
            except Exception as e:
                res = ("err", {"error": str(e)})
            self.q.put(("call", lambda: self.after_send(res)))
        threading.Thread(target=work, daemon=True).start()

    def after_send(self, res):
        kind, r = res
        if kind == "ok" and r.get("ok"):
            messagebox.showinfo(APP, f"Transação enviada.\n\nID: {r['txid']}\n\nAguarde entrar em um bloco.")
            self.to_var.set("")
            self.amount_var.set("")
            self.nb.select(0)
            self.refresh_now()
        else:
            messagebox.showerror(APP, f"O nó recusou a transação:\n{r.get('error', 'erro desconhecido')}")

    # --- fluxo de carteiras -------------------------------------------------
    def wallets_dir(self):
        return os.path.join(app_dir(), "wallets")

    def new_path(self):
        d, n = self.wallets_dir(), 1
        while True:
            p = os.path.join(d, "carteira.wallet" if n == 1 else f"carteira-{n}.wallet")
            if not os.path.exists(p):
                return p
            n += 1

    def startup(self):
        last = self.cfg.get("last_wallet")
        if last and os.path.exists(last):
            self.open_path(last)
        else:
            self.welcome()

    def welcome(self):
        win = tk.Toplevel(self.root)
        win.title("Bem-vindo")
        win.configure(bg=self.pal["bg"])
        win.transient(self.root)
        ttk.Label(win, text="MiniCoin Wallet", style="Head.TLabel").pack(padx=30, pady=(24, 4))
        ttk.Label(win, text="Escolha como começar:", style="Muted.TLabel").pack(padx=30, pady=(0, 12))
        for text, fn in (("Criar nova carteira", self.create_wallet),
                         ("Restaurar a partir das 24 palavras", self.restore_wallet),
                         ("Importar wallet.json (do wallet.py)", self.import_json),
                         ("Abrir arquivo .wallet", self.open_dialog)):
            ttk.Button(win, text=text, width=38, command=lambda f=fn: (win.destroy(), f())).pack(padx=30, pady=4)
        ttk.Button(win, text="Agora não", command=win.destroy).pack(pady=(8, 20))
        win.grab_set()

    def ask_new_password(self):
        while True:
            p1 = simpledialog.askstring(APP, "Escolha uma senha para proteger esta carteira\n(mínimo 6 caracteres):",
                                        show="*", parent=self.root)
            if p1 is None:
                return None
            if len(p1) < 6:
                messagebox.showerror(APP, "A senha precisa ter pelo menos 6 caracteres.")
                continue
            p2 = simpledialog.askstring(APP, "Repita a senha:", show="*", parent=self.root)
            if p2 is None:
                return None
            if p1 != p2:
                messagebox.showerror(APP, "As senhas não conferem.")
                continue
            return p1

    def text_dialog(self, title, intro, text="", editable=False, button="OK", height=6):
        win = tk.Toplevel(self.root)
        win.title(title)
        win.transient(self.root)
        win.configure(bg=self.pal["bg"])
        out = {"v": None}
        ttk.Label(win, text=intro, wraplength=520, justify="left").pack(padx=18, pady=(16, 8), anchor="w")
        box = tk.Text(win, width=58, height=height, wrap="word", font=("Consolas", 12), bg=self.pal["surface"],
                      fg=self.pal["fg"], insertbackground=self.pal["fg"], relief="flat", highlightthickness=1,
                      highlightbackground=self.pal["line"], padx=10, pady=8)
        box.insert("1.0", text)
        if not editable:
            box.configure(state="disabled")
        box.pack(padx=18, pady=4)

        def ok():
            out["v"] = box.get("1.0", "end").strip()
            win.destroy()
        ttk.Button(win, text=button, style="Accent.TButton", command=ok).pack(pady=14)
        win.grab_set()
        box.focus_set()
        self.root.wait_window(win)
        return out["v"]

    @staticmethod
    def seed_grid(words):
        w = words.split()
        return "\n".join("   ".join(f"{j + 1:>2}. {w[j]:<9}" for j in range(i, i + 4)) for i in range(0, 24, 4))

    def show_new_seed(self, words):
        """Mostra a seed e exige a confirmacao de 3 palavras. True se o usuario confirmou."""
        w = words.split()
        while True:
            ok = self.text_dialog("Anote sua seed",
                                  "Estas 24 palavras são o backup da sua carteira. Anote-as em papel, na ordem, "
                                  "e guarde em local seguro. Quem tiver estas palavras controla suas moedas, e sem elas "
                                  "não há como recuperar a carteira.", self.seed_grid(words), button="Anotei as palavras")
            if ok is None:
                return False
            pos = sorted(secrets.SystemRandom().sample(range(24), 3))
            good = True
            for p in pos:
                a = simpledialog.askstring(APP, f"Para confirmar o backup, digite a palavra nº {p + 1}:", parent=self.root)
                if a is None:
                    return False
                if a.strip().lower() != w[p]:
                    good = False
                    break
            if good:
                return True
            messagebox.showerror(APP, "Palavra incorreta. Confira o que você anotou.")

    def create_wallet(self):
        words = Mnemonic("english").to_mnemonic(secrets.token_bytes(32))
        if not self.show_new_seed(words):
            return
        pw = self.ask_new_password()
        if pw is None:
            return
        w = Wallet.from_mnemonic(words, self.new_path(), pw)
        w.save()
        self.set_wallet(w)

    def restore_wallet(self):
        words = self.text_dialog("Restaurar carteira", "Digite as 24 palavras da sua seed, separadas por espaço:",
                                 editable=True, button="Restaurar", height=5)
        if not words:
            return
        pw = self.ask_new_password()
        if pw is None:
            return
        try:
            w = Wallet.from_mnemonic(words, self.new_path(), pw)
        except ValueError as e:
            messagebox.showerror(APP, str(e))
            return
        w.save()
        self.set_wallet(w)

    def import_json(self):
        path = filedialog.askopenfilename(title="Escolha o wallet.json do wallet.py",
                                          filetypes=[("wallet.json", "*.json"), ("Todos", "*.*")])
        if not path:
            return
        try:
            with open(path, encoding="utf-8") as f:
                d = json.load(f)
            priv = d["private_key"]
            tmp = Wallet("single", priv, 1, "", "")
            if d.get("address") and d["address"] != tmp.addresses()[0]:
                raise ValueError("endereço do arquivo não confere com a chave")
        except Exception as e:
            messagebox.showerror(APP, f"Não foi possível importar: {e}")
            return
        pw = self.ask_new_password()
        if pw is None:
            return
        w = Wallet("single", priv, 1, self.new_path(), pw)
        w.save()
        self.set_wallet(w)
        messagebox.showinfo(APP, f"Importado. Endereço: {w.addresses()[0]}\n\nO arquivo wallet.json continua sem senha "
                            "no seu disco. Depois de guardar um backup, apague-o.")

    def open_dialog(self):
        path = filedialog.askopenfilename(title="Abrir carteira", initialdir=self.wallets_dir(),
                                          filetypes=[("Carteira MiniCoin", "*.wallet"), ("Todos", "*.*")])
        if path:
            self.open_path(path)

    def open_path(self, path):
        while True:
            pw = self.ask_password(f"Senha da carteira\n{os.path.basename(path)}")
            if pw is None:
                return
            try:
                self.set_wallet(Wallet.open(path, pw))
                return
            except WrongPassword:
                messagebox.showerror(APP, "Senha incorreta.")
            except Exception as e:
                messagebox.showerror(APP, f"Não foi possível abrir: {e}")
                return

    def set_wallet(self, wallet):
        if self.stop:
            self.stop.set()
            self.wake.set()
        self.wallet, self.snap = wallet, None
        self.cfg["last_wallet"] = wallet.path
        self.save_cfg()
        self.root.title(f"{APP} - {os.path.basename(wallet.path)}")
        self.bal_var.set("...")
        self.sub_var.set("Conectando ao nó...")
        self.hist.delete(*self.hist.get_children())
        self.addr_tree.delete(*self.addr_tree.get_children())
        self.from_box["values"] = []
        self.from_box.set("")
        self.fill_receive()
        self.stop, self.wake = threading.Event(), threading.Event()
        threading.Thread(target=self.poll_loop, args=(wallet, self.stop, self.wake), daemon=True).start()

    def backup(self):
        if not self.wallet:
            return
        pw = self.ask_password("Digite a senha da carteira:")
        if pw is None:
            return
        if not hmac.compare_digest(pw.encode(), self.wallet.password.encode()):
            messagebox.showerror(APP, "Senha incorreta.")
            return
        if self.wallet.kind == "seed":
            self.text_dialog("Backup", "Sua seed de 24 palavras. Não compartilhe com ninguém.",
                             self.seed_grid(self.wallet.mnemonic()))
        else:
            self.text_dialog("Backup", "Sua chave privada (esta carteira veio de um wallet.json e não tem seed). "
                             "Não compartilhe com ninguém.", self.wallet.secret, height=3)

    def change_password(self):
        if not self.wallet:
            return
        old = self.ask_password("Senha atual:")
        if old is None:
            return
        if not hmac.compare_digest(old.encode(), self.wallet.password.encode()):
            messagebox.showerror(APP, "Senha incorreta.")
            return
        new = self.ask_new_password()
        if new is None:
            return
        self.wallet.password = new
        self.wallet.save()
        messagebox.showinfo(APP, "Senha alterada.")

    def set_node(self):
        url = simpledialog.askstring("Servidor", "Endereço do nó MiniCoin:", initialvalue=self.node, parent=self.root)
        if not url:
            return
        url = url.strip().rstrip("/")
        if not url.startswith(("http://", "https://")):
            messagebox.showerror(APP, "O endereço deve começar com http:// ou https://")
            return
        self.node = url
        self.cfg["node"] = url
        self.save_cfg()
        self.refresh_now()

    def quit(self):
        if self.stop:
            self.stop.set()
            self.wake.set()
        self.root.destroy()


def main():
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)     # texto nitido no Windows
    except Exception:
        pass
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
