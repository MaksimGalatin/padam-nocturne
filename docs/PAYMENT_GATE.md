# Payment gate for agents

An agent may ask to pay; code decides whether a Solana transaction may be signed. The gate signs and sends nothing:
the key and the sending stay with the owner (a hardware wallet, a multisig or a separate signer).

## Separate Treasury Guard authority

The signed owner policy can set `payment_authority` to `treasury`. The default is `local`, including for existing
policies. Entering treasury mode requires an authenticated policy with a positive epoch higher than the previously
recorded epoch. The gate records the epoch and authority together in its persistent payment database and refuses
local payment authorization with `treasury_required`. Changing the recorded authority again requires an authenticated
policy at a strictly greater epoch. Existing databases are migrated when the policy epoch is checked.

The financial boundary is as follows.

| Responsibility | NOCTURNE | Treasury Guard 0.7.1 |
| --- | --- | --- |
| Agent task, context and payment intent | Authoritative | Receives an independently approved request |
| Owner policy, approved invoice and limits | Local mode only | Authoritative in treasury mode |
| Reservation, replay prevention and spending ledger | Local mode only | Authoritative in treasury mode |
| Network validation | Optional owner-pinned RPC in local mode | Two pinned RPCs for devnet verification |
| Signing keys and transaction submission | Outside the agent and payment gate | Separate operator-controlled signer and transaction lifecycle |
| Finality, financial recovery and provider evidence | Local reservation outcome | Verified devnet settlement and recovery procedures |

Before an operator changes authority, resolve outstanding local reservations, stop any legacy local payment
execution, and preserve the local ledger for reconciliation. Use one authoritative ledger and an isolated
owner-controlled payment account. The separate financial service must enforce its own policy, limits, approvals
and finality checks. A text response or process status supplied by an agent is insufficient payment authorization.
The integration boundary does not transfer credentials, sign transactions, submit payments or create financial
entries in the Treasury Guard ledger. Record settlement only after independently verified financial evidence.

Use the same persistent payment database across restarts and keep both its files and the owner's policy under
operator control. Enforce the authority in every external signer and payment entry point. Application-level
authority persistence alone cannot establish isolation from processes that share the owner's operating-system
privileges or from legacy executors. A production rollout requires separate operator privileges, reviewed
configuration, independent security review and live acceptance in a dedicated test environment before real funds
are enabled.

## Owner setup

```bash
export PADAM_POLICY_KEY='a long random string kept by the owner'
export PADAM_INVOICE_KEY='another long random string kept by the owner'
```

**The keys are environment variables, and that is the weak point.** Every process started from a shell that has them
inherits them, an agent included, and a process of the same user can also read them from `/proc/<pid>/environ`. Whoever
holds `PADAM_INVOICE_KEY` can sign invoices; whoever holds `PADAM_POLICY_KEY` can seal a policy. So set them only in the
owner's own shell or signer process, never in the shell, service or container the agent runs in. Better, keep them in the
OS keyring (Windows DPAPI, macOS Keychain, Secret Service) and load them into that one process when needed. PADAM itself
reads them only from the environment.

`~/.padam/payment_policy.json` must be **sealed** (signed with `PADAM_POLICY_KEY`). An unsigned policy is refused
(`policy_unsigned`). For a test setup the owner can allow an unsigned policy at the default path with
`PADAM_PAYMENT_ALLOW_UNSIGNED=1`; this is weaker, because any process running as the owner can then write the policy,
and it is ignored under `PADAM_STRICT=1`, on Windows (where the file permissions are not checked) and for a policy path
given by `pay-check --policy` or `PADAM_PAYMENT_POLICY`. The epoch of an unsigned policy is never saved.

The file and its folder must be regular, owned by the owner (or root) and not writable by group or others
(`policy_writable`, `policy_owner`, `policy_file`); the file is opened without following symbolic links
(`policy_symlink`), and every check is made on the opened file, so swapping in a link between the check and the read
does not work.

```json
{
  "allowed_destinations": ["<payee wallet or token account>"],
  "allowed_mints": ["EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"],
  "mint_decimals": {"EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v": 6},
  "mint_caps": {"EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v":
                {"per_tx_cap": 5000000, "hourly_cap": 10000000, "daily_cap": 20000000, "monthly_cap": 200000000}},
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

Raise `epoch` with every change: an older policy is refused (`policy_rollback`). Only a sealed policy moves the
saved epoch forward.

## Per payment

```bash
padam pay-sign --destination <payee> --amount 250000 --mint <mint> --task task-42   # owner signs the invoice
padam pay-check --tx <base64 transaction> --invoice invoice.json --payer <payer>     # 0 = reserved, 2 = refused
padam pay-settle <reservation_id>            # after the transaction landed (also after the reservation expired)
padam pay-settle <reservation_id> --failed --owner-checked-chain   # owner only, see below
```

`pay-sign` and `pay-settle` are owner steps. Each shows the payee and the amount on the controlling terminal
(`/dev/tty`, not standard input) and goes on only when the owner types the amount; without a terminal, or with any other
answer, nothing is done (`owner_confirmation`, exit 2). There is no flag that skips the question, because an agent could
pass the flag. A process without a terminal (an agent's tool call, a service, cron) cannot answer it; an agent that can
open a pseudo-terminal itself can, so this does not replace keeping the keys out of the agent's environment. For a
scripted owner flow use the Python API in the owner's own process, with the key: `pg.sign_invoice(inv, key)` and
`pg.Ledger(store).settle(...)`.

`pay-check` reads the owner's policy at `~/.padam/payment_policy.json`. `--policy <file>` and `PADAM_PAYMENT_POLICY`
are chosen by whoever runs the command, so a policy from there is accepted only when it is sealed with
`PADAM_POLICY_KEY`, and under `PADAM_STRICT=1` not at all (`policy_path`).

### Who decides: run `check()` in the signer

`"allowed": true` printed by `pay-check` is only as trustworthy as the process that printed it. If the agent can run
that process, it can also print the JSON itself. **The separate signer named above must call `pg.check()` itself** on the
exact bytes it is about to sign, with its own policy and key, and sign only when that call returns. The decision
carries `payer` and `message_sha256` (SHA-256 of the transaction message, the bytes after the signatures; also stored
in the ledger row): a signer that receives a decision from elsewhere must at least compare
`pg.message_sha256(tx) == decision["message_sha256"]` and the payer before signing.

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

Caps are per asset, counted in that asset's **base units** (lamports for SOL, the token's smallest unit for a mint).
The same number means very different money: `5000000` is 0.005 SOL but 5 USDC (6 decimals). So the top-level
`per_tx_cap`, `hourly_cap`, `daily_cap` and `monthly_cap` apply to **SOL only**, and every mint in `allowed_mints` must
have its own caps in `mint_caps`, in its own units. An allowed mint without an entry in `mint_caps` is refused when the
policy is loaded and when a payment in it is checked (`mint_caps`). A missing `per_tx_cap`, `daily_cap` or
`monthly_cap` in an entry is 0 (payments refused); `hourly_cap` 0 is off, as at the top level.

The budgets still add up across assets: with SOL and two allowed mints, each spends up to its own `daily_cap` in a day.
There is **no price** inside `check()` and no cross-asset total: the gate does not convert between assets, and it does
not guess prices. If you need one budget in dollars, allow a single asset (for example one stablecoin and no SOL
payments) and set the caps for it, or compute the caps yourself before sealing the policy (`pg.sol_price_usd()` gives a
median SOL price; it is a helper and is never called by `check()`).

### Priority fee

A nonzero compute-unit price needs an explicit `SetComputeUnitLimit` in the same transaction (`priority_fee`): without
one the network charges the price for its default limit, up to 1.4M units, which the gate cannot know. The fee is
`price × limit / 1,000,000` rounded up, and must not exceed `max_priority_fee_lamports`.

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
simulated payee must receive at least `amount − amount × max_fee_bps / 10000` (the whole amount for SOL). The helper
`pg.check_balance_deltas` uses `max_fee_bps=0` (the whole amount) unless you pass another value.

A payment may create at most one associated token account, and only the one it pays into: funder = payer, account =
the transfer's destination, wallet = the invoice's destination, the same mint and token program, all six accounts.

With `rpc_url` in the policy every `pay-check` also runs the transaction in a network simulation before it is reserved:
the node must serve mainnet (genesis hash), the balance must be finalized and at most 90 seconds old, the payer may lose
no more than the payment and the fees, and the payee must receive the amount (less the allowed token fee). A silent or broken node means refusal. The
address is part of the signed policy, so an agent can neither skip the check nor point it at its own node. Nothing is
signed or sent. Without `rpc_url` the gate works offline.

`pg.sol_price_usd()` gives the median SOL price of CoinGecko, Binance, Kraken and Coinbase and refuses when they disagree;
call it yourself when an invoice is set in dollars.

## What is refused

| code | meaning |
|---|---|
| `kill_switch` | PADAM kill switch or `PADAM_STRICT=1` |
| `invoice_signature`, `invoice_expired`, `invoice_replay`, `invoice_format` | a field of the invoice changed or the signature is not 64 hex characters, it expired, it was already used, or a field is missing or of the wrong type |
| `payee`, `payee_timelock`, `blackhole`, `address_format` | payee not allowed, added too recently, a program or burn address, not a 32-byte base58 address |
| `destination`, `curve_domain`, `source`, `signers`, `payer` | the transaction pays someone else, an ATA of a non-wallet, is authorised or signed by someone else |
| `ix_program`, `ix_token`, `ix_system`, `ix_ata`, `ix_compute`, `transfers` | anything but one transfer with at most one ATA creation (the payee's own), memo and compute budget |
| `amount`, `amount_step`, `amount_range`, `dust`, `decimals`, `mint`, `token_fee`, `priority_fee` | amount above the invoice, not a multiple of the policy step, outside u64, below the floor, wrong decimals or token, fees above the policy, a plain Token-2022 transfer of a mint not in `fee_free_mints` |
| `mint_caps` | an allowed mint has no caps of its own |
| `per_tx_cap`, `hourly_cap`, `daily_cap`, `monthly_cap`, `metronome`, `circuit_breaker` | caps (reserved, expired and confirmed payments included; only owner-settled `FAILED` is not), minimum interval, payments per hour (expired attempts included) |
| `ledger_lock` | the ledger lock file cannot be opened or locked |
| `settle_unverified`, `settle_too_early` | `--failed` without the owner flag, or before the blockhash can have expired |
| `owner_confirmation` | `pay-sign` or `pay-settle` without the owner's answer on the terminal |
| `internal` | an unexpected error inside the check; the payment is refused and the refusal is audited |
| `memo`, `memo_secret` | memo not allowed, more than one memo, not the invoice hash, or containing a secret or key-shaped data |
| `simulation`, `simulation_failed`, `stale_snapshot`, `cluster`, `rpc_error`, `rpc_envelope`, `rpc_unreachable` | the simulated payment takes more than it should or the network refuses it, an old balance, a wrong network, a broken or silent node (only with `rpc_url`) |
| `policy_*`, `json_*` | missing, writable, not owned by the owner, symlinked or not a regular file, unsigned (`policy_unsigned`), from a caller-chosen path under `PADAM_STRICT` (`policy_path`) or rolled-back policy; duplicate keys, NaN, too deep or too large JSON |
| `tx_too_large`, `tx_lookup`, `tx_version`, `tx_malformed`, `tx_truncated` | over 1232 bytes, address lookup tables (cannot be checked offline), unknown version, broken bytes, non-canonical length encoding, the same account twice, a read-only fee payer, a read-only source or destination of the transfer, wrong number of signature slots, zero blockhash |

Every decision goes to the PADAM audit chain with its task id.

## Limits

The gate reads only what is in the transaction. It does not know the price inside a pool, it cannot resolve address
lookup tables offline, and a network simulation is only as honest as the RPC it asks (hence the genesis check — use your
own node or two providers for large amounts).

## Extended Treasury Shield (`padam.treasury_shield`)

The package `padam.treasury_shield` complements the core gate and the standalone `Treasury Guard 0.7.1` boundary with:

- **`tx_inspector`**: canonical Legacy and `MessageV0` parser with byte-for-byte **Round-Trip reconstruction**, Token-2022 `TransferCheckedWithFee` (opcode `26`), `CreateIdempotent` ATA binding, compute-unit quantization (`cu_step`), strict `Memo` modes (`none`, `hash`, `padam`, `invoice`, `any`), and canonical Ed25519 scalar checks (`0 < S < L`).
- **`policy_vault`**: `SovereignPolicyVault` with host hardware fingerprinting, monotonic anti-rollback `policy_epoch` + `payment_authority` persistence, `PRAGMA trusted_schema=OFF`, and HMAC/SHA-256 `tamper_evident_ledger` with verifiable checkpoints.
- **`resilience`**: ten resilience modules (`HeterogeneousSplitQuorum`, `MicroVaultCap`, `DeterministicBillingMetronome`, `PolicyTimelockQueue`, `DynamicInvoiceVerifier`, `MedianPriceOracle`, `PostQuantumSafeVault`, `VolatileRamKeyGuard`, `TwoPhaseQuotaLedger`, `SleeperInjectionGuard`).
- **`sim_delta`**: `RpcSimulationDeltaVerifier` parsing 165-byte SPL/Token-2022 account binary layouts (rejecting frozen accounts `state == 2`, unexpected delegates, or owner mismatches) and verifying dual-RPC `Signed Delta Direction`.
- **`omega_guards`**: `Omega100SupremeShield` evaluating 100 named checks in 8 stages (`OMEGA-G001`..`OMEGA-G100`), exposed via `pg.check_supreme(...)`. These are 100 refusal points, not 100 independent algorithms: `G077`–`G083` read one shared simulation result, and `G085`, `G086`, `G092`–`G099` check flags reported by the caller.
- **`signer_isolation`**: loopback-only `SignerDaemon` / `IpcClient` (POSIX `AF_UNIX` `0o600` or mutually authenticated HMAC+nonce loopback on Windows/macOS), `SafeTreasuryMcpServer`, and `TreasuryGuardBridge` (sanitized-env subprocess bridge to `padam-treasury-guard`, authority transition audit, and SQLite snapshot integrity checks). The daemon runs as a thread of the process that starts it: run it as a separate process under another account for real key isolation. Direct `Ledger.reserve()`, `TreasuryComputeManager.execute_topup()`, and `token_autonomy.execute_approved_topup()` also refuse execution when `payment_authority == 'treasury'`.
- **`auditor_linter`**: static AST & regex analyzer (`OMEGA-001`..`OMEGA-018` and `OMEGA-AST-01`..`03`) with SARIF 2.1.0 export (`inspect_mcp_package(..., include_omega_treasury=True)`).
