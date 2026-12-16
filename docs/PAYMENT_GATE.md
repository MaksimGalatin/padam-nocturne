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
padam pay-settle <reservation_id>            # after the transaction landed (also after the reservation expired)
padam pay-settle <reservation_id> --failed --owner-checked-chain   # owner only, see below
```

### Reservations and caps

A reservation is `RESERVED` for `reservation_ttl_s` (60 s by default). If nobody confirms it in time it becomes
`EXPIRED`, which means **the outcome is unknown**, not "no money left": the gate signs and sends nothing, and an
approved transaction can still land while its blockhash is valid. So `RESERVED`, `EXPIRED` and `CONFIRMED` all count
toward `hourly_cap`, `daily_cap` and `monthly_cap`; a late `pay-settle <id>` turns `EXPIRED` into `CONFIRMED`.

Only `FAILED` frees the caps, and only the owner sets it:

1. look the transaction's signature up on chain (`getSignatureStatuses`, or an explorer) and make sure it did not land;
2. wait until its blockhash has expired. The gate refuses `FAILED` earlier than 300 s after the reservation
   (`settle_too_early`): a blockhash lives for 150 blocks, usually 60–90 s, and the gate refuses durable-nonce
   transactions, so after that the transaction can no longer land;
3. run `padam pay-settle <id> --failed --owner-checked-chain`. Without `--owner-checked-chain` the command refuses
   (exit 2) and the reservation keeps counting. In Python: `Ledger.settle(id, confirmed=False, owner_checked=True)`.

The flag records the owner's statement; it is not a proof. Do not give an agent a shell in which it can run
`pay-settle`, `pay-sign` or edit the policy (see the review notes on PG-3).

The check and the reservation run under one lock: a lock file next to the database (`<db>.paylock`, `flock` on POSIX,
`msvcrt.locking` on Windows) plus the store's own lock, so parallel threads or processes cannot both pass a cap that
leaves room for one payment. The network simulation runs before the lock.

### Caps are per asset, in base units

Caps are per asset: SOL and each allowed mint has its own `per_tx_cap`, `hourly_cap`, `daily_cap` and `monthly_cap`
budget, counted in that asset's **base units** (lamports for SOL, the token's smallest unit for a mint). The same
number means very different money: `per_tx_cap: 5000000` is 0.005 SOL but 5 USDC (6 decimals). With SOL and two
allowed mints, up to three times `daily_cap` can leave in one day. There is **no price** inside `check()` and no
cross-asset total: the gate does not convert between assets, and it does not guess prices. If you need one budget in
dollars, allow a single asset (for example one stablecoin and no SOL payments) and set the caps for it, or compute the
caps yourself before sealing the policy (`pg.sol_price_usd()` gives a median SOL price; it is a helper and is never
called by `check()`).

### Memo

`memo_mode` defaults to `"hash"`: the only allowed memo is `pg.expected_memo(invoice)`. A memo is public forever, so
free text needs `"memo_mode": "any"` in the policy. In every mode a payment carries at most one memo. In `"any"` mode
a memo is refused (`memo_secret`) when `safety.redact` finds a secret or it holds a hex run of 32+ characters (also
when split by spaces or punctuation), a list of 16+ byte values (a `solana-keygen` JSON array) or a base58 run of 40+
characters (a key or seed; this also refuses an address written into the memo). Keep `amount_step` on as well: low
digits of the amount can carry data too.

### Token-2022 and ATA creation

On a Token-2022 mint with the TransferFee extension a plain `TransferChecked` still withholds the mint's fee, which the
transaction does not show. So Token-2022 payments must use `TransferCheckedWithFee` (checked against `max_fee_bps`),
unless the owner lists the mint in `"fee_free_mints"`, stating that it has no transfer fee. With `rpc_url`, the
simulated payee must receive at least `amount − amount × max_fee_bps / 10000` (the whole amount for SOL).

A payment may create at most one associated token account, and only the one it pays into: funder = payer, account =
the transfer's destination, wallet = the invoice's destination, the same mint and token program, all six accounts.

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
| `ix_program`, `ix_token`, `ix_system`, `ix_ata`, `ix_compute`, `transfers` | anything but one transfer with at most one ATA creation (the payee's own), memo and compute budget |
| `amount`, `amount_step`, `amount_range`, `dust`, `decimals`, `mint`, `token_fee`, `priority_fee` | amount above the invoice, not a multiple of the policy step, outside u64, below the floor, wrong decimals or token, fees above the policy, a plain Token-2022 transfer of a mint not in `fee_free_mints` |
| `per_tx_cap`, `hourly_cap`, `daily_cap`, `monthly_cap`, `metronome`, `circuit_breaker` | caps (reserved, expired and confirmed payments included; only owner-settled `FAILED` is not), minimum interval, payments per hour (expired attempts included) |
| `ledger_lock` | the ledger lock file cannot be opened or locked |
| `settle_unverified`, `settle_too_early` | `--failed` without the owner flag, or before the blockhash can have expired |
| `memo`, `memo_secret` | memo not allowed, more than one memo, not the invoice hash, or containing a secret or key-shaped data |
| `simulation`, `simulation_failed`, `stale_snapshot`, `cluster`, `rpc_error`, `rpc_envelope`, `rpc_unreachable` | the simulated payment takes more than it should or the network refuses it, an old balance, a wrong network, a broken or silent node (only with `rpc_url`) |
| `policy_*`, `json_*` | missing, writable, symlinked, unsigned or rolled-back policy; duplicate keys, NaN, too deep or too large JSON |
| `tx_too_large`, `tx_lookup`, `tx_version`, `tx_malformed`, `tx_truncated` | over 1232 bytes, address lookup tables (cannot be checked offline), unknown version, broken bytes, wrong number of signature slots, zero blockhash |

Every decision goes to the PADAM audit chain with its task id.

## Limits

The gate reads only what is in the transaction. It does not know the price inside a pool, it cannot resolve address
lookup tables offline, and a network simulation is only as honest as the RPC it asks (hence the genesis check — use your
own node or two providers for large amounts).
