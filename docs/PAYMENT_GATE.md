# Payment gate for agents

An agent may ask to pay; code decides whether a Solana transaction may be signed. The gate signs and sends nothing:
the key and the sending stay with the owner (a hardware wallet, a multisig or a separate signer).

## Owner setup

```bash
export PADAM_POLICY_KEY='a long random string kept by the owner'
export PADAM_INVOICE_KEY='another long random string kept by the owner'
```

`~/.padam/payment_policy.json` (seal it, so an agent cannot raise a cap by editing the file):

```json
{
  "allowed_destinations": ["<payee wallet or token account>"],
  "allowed_mints": ["EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"],
  "mint_decimals": {"EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v": 6},
  "per_tx_cap": 5000000, "hourly_cap": 10000000, "daily_cap": 20000000, "monthly_cap": 200000000,
  "min_amount": 1000, "amount_step": 1000, "min_interval_s": 60, "max_tx_per_hour": 10,
  "max_priority_fee_lamports": 100000, "max_fee_bps": 100,
  "payee_added_at": {"<payee>": 1765670400}, "payee_timelock_s": 86400,
  "memo_mode": "hash", "epoch": 1,
  "rpc_url": "https://api.mainnet-beta.solana.com"
}
```

```python
from padam import payment_gate as pg
import json, os
body = json.load(open("payment_policy.json"))
json.dump(pg.seal_policy(body, os.environ["PADAM_POLICY_KEY"].encode()), open("payment_policy.json", "w"))
```

Raise `epoch` with every change: an older policy is refused (`policy_rollback`).

## Per payment

```bash
padam pay-sign --destination <payee> --amount 250000 --mint <mint> --task task-42   # owner signs the invoice
padam pay-check --tx <base64 transaction> --invoice invoice.json --payer <payer>     # 0 = reserved, 2 = refused
padam pay-settle <reservation_id>            # after the transaction landed; --failed if it did not
```

With `rpc_url` in the policy every `pay-check` also runs the transaction in a network simulation before it is reserved:
the node must serve mainnet (genesis hash), the balance must be finalized and at most 90 seconds old, the payer may lose
no more than the payment and the fees, and the payee must receive something. A silent or broken node means refusal. The
address is part of the signed policy, so an agent can neither skip the check nor point it at its own node. Nothing is
signed or sent. Without `rpc_url` the gate works offline.

`pg.sol_price_usd()` gives the median SOL price of CoinGecko, Binance, Kraken and Coinbase and refuses when they disagree;
call it yourself when an invoice is set in dollars.

## What is refused

| code | meaning |
|---|---|
| `kill_switch` | PADAM kill switch or `PADAM_STRICT=1` |
| `invoice_signature`, `invoice_expired`, `invoice_replay` | a field of the invoice changed, it expired, or it was already used |
| `payee`, `payee_timelock`, `blackhole`, `address_format` | payee not allowed, added too recently, a program or burn address, not a 32-byte base58 address |
| `destination`, `curve_domain`, `source`, `signers`, `payer` | the transaction pays someone else, an ATA of a non-wallet, is authorised or signed by someone else |
| `ix_program`, `ix_token`, `ix_system`, `ix_ata`, `ix_compute`, `transfers` | anything but one transfer with ATA creation, memo and compute budget |
| `amount`, `amount_step`, `amount_range`, `dust`, `decimals`, `mint`, `token_fee`, `priority_fee` | amount above the invoice, not a multiple of the policy step, outside u64, below the floor, wrong decimals or token, fees above the policy |
| `per_tx_cap`, `hourly_cap`, `daily_cap`, `monthly_cap`, `metronome`, `circuit_breaker` | caps (reservations included), minimum interval, payments per hour (expired attempts included) |
| `memo`, `memo_secret` | memo not allowed, not the invoice hash, or containing a secret |
| `simulation`, `simulation_failed`, `stale_snapshot`, `cluster`, `rpc_error`, `rpc_envelope`, `rpc_unreachable` | the simulated payment takes more than it should or the network refuses it, an old balance, a wrong network, a broken or silent node (only with `rpc_url`) |
| `policy_*`, `json_*` | missing, writable, symlinked, unsigned or rolled-back policy; duplicate keys, NaN, too deep or too large JSON |
| `tx_too_large`, `tx_lookup`, `tx_version`, `tx_malformed`, `tx_truncated` | over 1232 bytes, address lookup tables (cannot be checked offline), unknown version, broken bytes, wrong number of signature slots, zero blockhash |

Every decision goes to the PADAM audit chain with its task id.

## Limits

The gate reads only what is in the transaction. It does not know the price inside a pool, it cannot resolve address
lookup tables offline, and a network simulation is only as honest as the RPC it asks (hence the genesis check — use your
own node or two providers for large amounts).
