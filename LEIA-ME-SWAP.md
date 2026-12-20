# Troca MiniCoin (MNC) ↔ Bitcoin (BTC) — troca atômica

Uma **troca atômica** (atomic swap) é uma troca entre duas pessoas **sem intermediário e sem confiança**:
ou as duas transferências acontecem, ou as duas voltam para os donos depois de um prazo.
Ela usa um contrato chamado **HTLC** (*hash time-locked contract*) em cada rede.

> ## ⚠️ Leia antes
> - Código **experimental e sem auditoria independente**. Erro de uso ou bug pode significar **perda total** do valor.
> - Por padrão tudo roda na **testnet** do Bitcoin (moedas sem valor). A mainnet exige
>   `--network mainnet --eu-entendo-os-riscos`. **Faça uma troca completa de teste antes.**
> - A troca **não é automática**: precisa de **uma outra pessoa** (contraparte) com o outro lado, e das duas
>   se comunicando (e-mail, chat) para combinar valores, chaves e prazos.
> - A MiniCoin é uma moeda educacional, sem liquidez de mercado. Quem aceita BTC por MNC está aceitando o risco da MNC.
> - Vender/trocar criptoativos pode ter obrigações legais e fiscais no seu país (no Brasil: Lei 14.478/2022,
>   regras da Receita/CVM/BCB). Consulte um profissional.
> - **Todos os nós MiniCoin precisam rodar este `blockchain.py` atualizado** (ele adiciona as transações HTLC
>   às regras da rede). Cadeias antigas continuam válidas.

## Como funciona (resumo)

1. **Alice** (iniciadora) gera um segredo e o seu hash (*hashlock*). Só ela conhece o segredo.
2. Alice trava o **primeiro** ativo num HTLC com o hashlock e um prazo **longo**.
3. **Bob** vê o hashlock, trava o **segundo** ativo na outra rede com o **mesmo** hashlock e um prazo **mais curto**.
4. Alice resgata o ativo de Bob — para isso ela **revela o segredo** publicamente na rede.
5. Bob lê o segredo e resgata o ativo de Alice.

Se algo travar, cada um recupera o que travou **depois do prazo**.

**Regra de ouro dos prazos:** o prazo de quem trava primeiro (iniciador) deve ser **maior** que o do segundo, com folga
(sugestão: 24 h e 12 h). Senão, Alice poderia resgatar o ativo de Bob no último minuto e Bob não teria tempo de resgatar o dele.

| | Bitcoin | MiniCoin |
|---|---|---|
| Contrato | endereço P2WSH com script `IF SHA256 <hash> EQUALVERIFY <pub> CHECKSIG ELSE <prazo> CLTV DROP <pub> CHECKSIG` | transação `htlc_lock` (valor fica em custódia da cadeia) |
| Resgate | witness `[assinatura, segredo, 1, script]` | `htlc_claim` com o segredo (só o destinatário, antes do prazo) |
| Devolução | witness `[assinatura, vazio, script]` + `nLockTime` ≥ prazo | `htlc_refund` (só quem travou, a partir do prazo) |
| Prazo | tempo Unix (CLTV por tempo) | altura de bloco |

## Preparação (cada parte)

```
pip install cryptography python-bitcointx
python swap.py btc-newkey            # cria btc_key.json (guarde! contém a chave privada)
```
Cada parte também precisa de uma carteira MiniCoin (`wallet.json` ou o arquivo `.wallet` da carteira gráfica)
e acesso a um nó MiniCoin (`--node http://...`).
Compartilhe com a outra parte apenas: **chave pública Bitcoin**, **endereço MiniCoin**, endereço Bitcoin para receber.

> A verificação local da transação Bitcoin usa a `libsecp256k1`. Se ela não existir no seu computador,
> o programa avisa e monta a transação sem esse teste.

## Exemplo: Alice tem BTC e quer MNC; Bob tem MNC e quer BTC

Combinem antes: quantidade de cada lado, chaves públicas, endereços, e que a Alice é a iniciadora.

**1. Alice cria o segredo e envia o hashlock ao Bob**
```
python swap.py new-secret                       # salva swap_secret.json  (NÃO envie o "preimage" a ninguém)
```

**2. Alice calcula o endereço HTLC no Bitcoin e trava o BTC** (prazo = agora + 24 h)
```
python swap.py btc-htlc --hashlock <HASHLOCK> --recipient-pub <PUB_BTC_DO_BOB> --refund-pub <PUB_BTC_DA_ALICE> --locktime <UNIXTIME>
```
Alice envia o valor combinado para o **Endereço HTLC** (de qualquer carteira Bitcoin) e passa ao Bob o **script (hex)** e o txid.
Bob confere: `python swap.py btc-status --script <SCRIPT>` — hashlock, chaves, prazo e valor devem ser os combinados.
**Bob só continua se tudo conferir e a saída tiver confirmações suficientes.**

**3. Bob trava os MNC** (prazo de ~12 h: `--hours 12`; ou `--blocks`)
```
python swap.py mnc-lock --node http://... --wallet wallet.json --to <ENDERECO_MNC_DA_ALICE> --amount 100 --hashlock <HASHLOCK> --hours 12
```
Guarde o **ID do HTLC** e passe à Alice. Ela confere: `python swap.py mnc-status --lock <ID>`.

**4. Alice resgata os MNC (revela o segredo)**
```
python swap.py mnc-claim --node http://... --wallet wallet.json --lock <ID> --preimage <PREIMAGE>
```

**5. Bob lê o segredo e resgata o BTC**
```
python swap.py mnc-status --lock <ID>                     # mostra "PREIMAGE REVELADO"
python swap.py btc-claim --script <SCRIPT> --key btc_key.json --to <ENDERECO_BTC_DO_BOB> --preimage <PREIMAGE> --broadcast
```

**Se a outra parte sumir**, depois do prazo cada um pede de volta o que travou:
```
python swap.py mnc-refund --lock <ID> ...                                   # MiniCoin: quando a altura passar do prazo
python swap.py btc-refund --script <SCRIPT> --key btc_key.json --to <SEU_ENDERECO_BTC> --broadcast
```
Se Alice sumir depois de Bob travar, o Bob pede os MNC de volta no prazo. Se Bob nunca travar, Alice pede o BTC de volta em 24 h.
Se o Bob perder o prazo de resgatar o BTC (por exemplo, ficou offline por mais de ~12 h depois que a Alice revelou o segredo),
**ele perde**: fique online até concluir.

## Cuidados importantes

- **Taxas e poeira (Bitcoin):** a taxa padrão é 5 sat/vB (`--fee-rate`). Saídas abaixo de 330 sat são recusadas pela rede.
  Em horas de rede cheia use taxa maior, senão a transação demora e o prazo pode vencer.
- **Prazo de tempo no Bitcoin:** a rede compara com o *tempo mediano* dos últimos blocos, que fica ~1 h atrás do relógio.
  A devolução só é aceita depois disso. Mantenha **folga** nos prazos.
- **Prazo na MiniCoin:** é por altura de bloco; `--hours` assume 10 s por bloco. Se a mineração for mais lenta ou
  rápida, o tempo real muda. Confira o prazo com `mnc-status`.
- **Confirmações:** espere confirmações das duas redes antes de travar o seu lado (no Bitcoin, pelo menos 1–3).
- **Reorganizações (reorg):** na MiniCoin, uma rede pequena com poucos mineradores pode sofrer reorganização
  de cadeia; aguarde vários blocos antes de considerar o travamento definitivo.
- **Segredo:** nunca revele o *preimage* antes de o outro lado estar travado e conferido.
- **Chaves:** `btc_key.json`, `wallet.json` e `swap_secret.json` dão controle sobre fundos. Faça backup e não compartilhe.
- **O que foi testado:** regras da MiniCoin (40 testes, inclusive com nó real minerando), simulação de uma troca completa
  com nó MiniCoin real + transações Bitcoin validadas pelo interpretador de scripts. **Não** foi testado com transações
  reais na rede Bitcoin (nem na testnet). O prazo (OP_CHECKLOCKTIMEVERIFY) é conferido por código próprio seguindo o BIP65,
  pois o interpretador da biblioteca não o implementa. Por isso: **teste na testnet primeiro.**
