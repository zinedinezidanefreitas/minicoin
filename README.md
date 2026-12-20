<p align="center"><img src="assets/coin.svg" width="120" alt="MiniCoin"></p>
MiniCoin (MNC)
Criptomoeda educacional escrita em Python: uma blockchain completa em dois arquivos, com carteira, rede de nós e explorador de blocos.
> Projeto de estudo. Não use para guardar valor que você não aceita perder.
O que tem
Transações assinadas com Ed25519 e nonce por conta (anti-replay)
Proof of Work com ajuste automático de dificuldade (alvo: 1 bloco a cada 10 s)
Rede P2P: blocos, transações e peers se propagam sozinhos; o nó adota a cadeia com mais trabalho acumulado
Persistência em disco: a cadeia é salva e revalidada ao reiniciar
Oferta limitada: recompensa inicial de 50 MNC, cai pela metade a cada 210 blocos (cerca de 21.000 MNC no total)
Carteira em linha de comando (`wallet.py`) e explorador web com tema claro e escuro
Início rápido (Windows PowerShell, Linux ou macOS)
Requer Python 3.10+.
```
git clone https://github.com/zinedinezidanefreitas/minicoin
cd minicoin
py -m pip install cryptography
```
(No Linux/macOS use `python3` no lugar de `py`.)
1. Criar sua carteira
```
py wallet.py new
```
Gera o `wallet.json` e mostra seu endereço (começa com `mc`).
O `wallet.json` guarda sua chave privada. Faça backup e nunca compartilhe.
2. Rodar um nó
Sozinho, minerando para você:
```
py blockchain.py --port 5000 --mine SEU_ENDERECO
```
Conectado a uma rede existente:
```
py blockchain.py --port 5000 --peer https://ENDERECO_DO_NO
```
Abra `http://localhost:5000` para ver o explorador de blocos.
3. Usar a carteira
```
py wallet.py balance
py wallet.py history
py wallet.py send mcENDERECO_DESTINO 5
```
Opções úteis: `--node http://host:porta` para escolher o nó e `--file` para outro arquivo de carteira.
Comprar MNC
Preço atual: R$ 0,10 por 1 MNC, vendido pelo criador da rede.
Crie sua carteira (`py wallet.py new`).
Envie por e-mail a quantidade desejada e o seu endereço `mc...` (nunca o `wallet.json`) para zfreitasdearaujo@gmail.com.
Combine o pagamento e receba o endereço do nó para o `--peer`.
Depois da confirmação, as moedas são enviadas ao seu endereço.
Avisos
Projeto educacional e experimental. Sem promessa de valor, lucro, recompra ou listagem.
Toda a oferta existente foi minerada pelo criador, que controla a rede inicial. A segurança é muito menor que a do Bitcoin.
Carteira perdida não tem recuperação.
Compre só o que aceita perder. Regras sobre criptoativos se aplicam no Brasil (Banco Central e CVM); cada pessoa responde pelo cumprimento da lei no seu caso.
Como funciona
Item	Valor
Unidade	1 MNC = 100.000.000 unidades (inteiros, sem ponto flutuante)
Endereço	`mc` + 40 hex de `sha256(chave pública)`
Assinatura	Ed25519 sobre `mc-tx-v1:` + corpo canônico da transação
Consenso	Proof of Work (SHA-256), maior trabalho acumulado vence
Dificuldade	Reajustada a cada 10 blocos, no máximo 4x por ajuste
Recompensa	50 MNC, metade a cada 210 blocos, mais as taxas do bloco
API HTTP do nó
Rota	Descrição
`GET /`	Explorador de blocos
`GET /info`	Altura, dificuldade, oferta, peers
`GET /chain?start=0&limit=100`	Blocos
`GET /block/<indice ou hash>`	Um bloco
`GET /tx/<id>`	Uma transação
`GET /address/<endereco>`	Saldo, nonce e histórico
`GET /mempool`	Transações pendentes
`POST /tx`	Envia transação assinada
`POST /block`	Recebe bloco de outro nó
`POST /peers`	Registra um peer
Segurança do repositório
O `.gitignore` já bloqueia `wallet.json`, chaves e dados locais do nó. Mesmo assim, confira o `git status` antes de cada commit.

## Carteira desktop (MiniCoin Wallet)

Carteira com janela, no estilo Electrum: seed de 24 palavras, arquivo criptografado com senha, vários endereços, histórico, envio, QR code e tema claro/escuro.

**Windows, sem instalar nada:** baixe o `MiniCoin.exe` na aba **Releases** deste repositório (gerado automaticamente pelo GitHub Actions).

**Pelo código:**

```
py -m pip install cryptography mnemonic segno
py minicoin_wallet.py
```

Para gerar o `.exe` você mesmo, dê dois cliques em `build_exe.bat` (o resultado fica em `dist\MiniCoin.exe`; precisa de cerca de 500 MB livres).

Na primeira abertura, escolha *Criar nova carteira* (e anote as 24 palavras) ou *Importar wallet.json* para trazer uma carteira criada com o `wallet.py`. A carteira precisa de um nó rodando (`blockchain.py`); o endereço padrão é `http://localhost:5000` e pode ser mudado em *Ferramentas > Servidor*.


## Troca MiniCoin ↔ Bitcoin (atomic swap, experimental)

A rede agora suporta contratos HTLC (`htlc_lock`, `htlc_claim`, `htlc_refund`), e o `swap.py` faz a troca
com Bitcoin sem intermediário. Leia o [LEIA-ME-SWAP.md](LEIA-ME-SWAP.md) antes de usar.
Código sem auditoria: teste na testnet; todos os nós devem rodar o `blockchain.py` atualizado.
