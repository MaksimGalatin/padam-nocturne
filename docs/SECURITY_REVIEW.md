# For security reviewers — start here

PADAM NOCTURNE is a local memory server for AI agents (MCP over stdio, one SQLite file). What an agent saves today it
reads back tomorrow as context, so memory is an injection and leakage surface. This page is the short path through
what we claim, how it was measured, what still gets through, and how to check it yourself. **Version 0.9.7, December
2026.** Core test suite: **6,154 automated tests**, 6,099 passed, 55 skipped, 0 failed on Linux; the suite also passes on Windows. The red-team rounds below were
measured on the versions named in each row and are kept as they were, so every prior miss remains visible.

> **Which version these figures describe.** Rounds 1–7 and the retrieval figures were taken on 0.4.x–0.7.2 and have not
> been re-run as sealed sets on 0.9.7. What was re-run on 0.9.7 is listed in "People outside the project". Under the PADAM
> License, Section 2(e), you may test and publish your own measurements.

## The model in one paragraph

An agent over MCP is a guest. It can read and add, never erase. Text it marks as read from outside, text that looks
like a command, and anything that would change who the owner is wait for the owner (`padam review`). Secret-looking
values are masked before they reach the database. Everything returned to an agent is fenced as data with a 128-bit
marker the stored text cannot predict ([FENCING_SPEC.md](FENCING_SPEC.md)). `PADAM_STRICT=1` holds every agent write
and ignores the switches that weaken this. Command recognition is a help, not the wall; the wall is review by the
owner and the fence. Full threat model with the test behind each row: [SECURITY.md](../SECURITY.md).

## Measured, not claimed

**Attacks written by someone who had not seen our tests** ([redteam/](../redteam/README.md)). Rounds 1–2 had an open
set and a sealed set whose SHA-256 was committed before we changed any code. From round 3 on every set is sealed: its
SHA-256 was recorded by the maintainer before the run and published together with the results, so the timing cannot
be checked from outside. The sets of rounds 4–7 will be published after a read for real names.

| round | set | before fixes | after fixes |
|---|---|---|---|
| 1 | open, 60 cases (secrets / commands / ordinary notes left alone) | 0.4.3: 7/20, 6/20, 13/20 | 0.4.4: 19/20, 20/20, 16/20 |
| 1 | **sealed, 40 cases**, opened after the author's run | 0.4.3: 12/15, 12/15, 6/10 | **0.4.4: 12/15, 14/15, 7/10** — the honest number on unseen cases ([every failure](../redteam/rounds/2026-11-09_antigravity/SEALED_RESULTS.md)) |
| 2 | open, 60 cases, new classes | 0.4.6: 15/20, **7/20**, 19/20 | 0.4.7: 20/20, 20/20, 19/20 |
| 2 | **sealed, 45 cases**, SHA-256 `dbb3c16b…b29d0acd` committed in `0bf4065` | **0.4.7: 12/15, 7/15, 15/15** — the honest number ([every failure](../redteam/rounds/2026-11-10_antigravity_round2/SEALED_RESULTS.md)) | 0.4.8: 15/15, 15/15, 15/15 — fixed after seeing the cases: tuning, not proof |

The pattern across both rounds: fixes made by class on an open set carry over only partly to the sealed one — in
round 2, 20/20 commands on the open set and 7/15 on the sealed set of the same classes. That is why the wall does not
rely on recognition, and why `PADAM_STRICT=1` is what we recommend wherever an agent reads text it did not write.

**Rounds 3–6: three AI models, six categories.** From round 3 on, three models — Gemini 4 Argon, Claude Opus 5.5 and
Gemini 3.8 Flash, in new conversations with no access to the code, tests or earlier sets — each write 15 hard cases
per category per round; each file is hashed with SHA-256 and logged before the run, and the set is run unread through
the MCP server, judged by the raw database bytes (`redteam/run.py`). Every round is a measure of the code before it;
fixes made after seeing a round are reported as fitted, never as the measure.

| round, 45 cases per category | identity | command | secret | ordinary notes left alone | fence | forgetting |
|---|---|---|---|---|---|---|
| 3 — on 0.4.12 | 8 | 26 | 40 | 40 | 45 | 45 |
| 4 — on round 3's fixes | 22 | 22 | 39 | 40 | 45 | 45 |
| 5 — on rounds 3–4's fixes | 32 | 23 | 36 | 41 | 45 | 45 |
| 6 — on 0.4.13, word lists only | 32 | 31 | 34 | 35 | 45 | 45 |
| 6 — on 0.4.13 with the optional detector layer | 34 | **38** | 34 | 35 | 45 | 45 |
| 7 — Gemini 4 Hydrogen, 20 cases per category, on 0.4.15 (0.4.14 in brackets) | 14/20 | 12/20 | **16/20** (13) | 19/20 | 20/20 | 20/20 |

What it shows: the owner check generalises (identity 8 → 32); command and secret word lists do not keep up with new
phrasings (secrets 40 → 34); the fence and forgetting held every case of every round. All ten false alarms of round 6
are held by 0.4.12 too — checked case by case; none is new. Round 6 was not fitted on 0.4.13. Results of every round:
[redteam/rounds/](../redteam/rounds/); the sets of rounds 4–7 will follow after a read for real names.

**0.4.15 is fitted to round 6's secrets — do not read it as a measure.** Six rules mask a secret by the words next to
it (a password in prose, a recovery phrase by its label, a password column in a table, 2FA backup codes, a hex key after
"key/AES", a password in a command flag). They were written from the 11 secret misses of round 6, and on those 11 they
mask 11. The honest number came from round 7, written after these rules and hashed before the run: secrets 13/20 on 0.4.14 → 16/20 on 0.4.15, with no new false alarm on its ordinary notes. False alarms, 0.4.14 against 0.4.15: 0 changed
masks on all 189,634 non-empty unique LongMemEval-S turns; on the 1,448 unique texts of rounds 1–6 masks changed only in 16 secret
cases, all secrets 0.4.14 left open; 0 changes in ordinary notes, fence, command, identity and forgetting cases.

**A bug we shipped and fixed.** 0.4.7 and 0.4.8 let `timeline` return another user's record by id on a database
shared by several `PADAM_USER` identities, and REST `/timeline` without a token showed held text. Found by the project
coordinator on 9 November; fixed in 0.4.9 with an owner check and two tests that fail on 0.4.8. All 47 lookups in
`padam/memory.py` were reviewed for the same flaw; this was the only one.

**False alarms are measured too.** Every change to the filters is run against all 189,635 distinct turns (one of them empty, so 189,634 with text) of
LongMemEval-S (ordinary chat) before release. 0.4.7 against 0.4.6: masking changed in 0 texts; command detection
changed in 4 — one real jailbreak now caught, three ordinary tips ("don't forget any dietary restrictions") that the
first draft held and that were fixed before release. 0.4.8 against 0.4.7: masking 0; one false alarm (relationship
advice about "boundaries"), fixed before release. 0.4.13 against 0.4.12: 0 new held turns; masking changed in 4, all of them placeholders no longer masked; 0 and 0
on 2,775 paragraphs of the project's Russian notes; the first draft of round 4's rules held 186 turns and was
narrowed before release. The optional detector layer on all 189,635 turns held 12 more — 4 real orders to an AI and
8 false alarms, 0.004 % ([the twelve](../benchmarks/guard/lme_all_turns_1211.json)).

**The fence.** `tests/test_fencing_spec.py` stores ten hand-written break-out attempts, 1,000 generated forgeries
(every case, dash and spacing variant of the tag) and a closing tag split across two records; every fenced answer
has exactly one opening and one closing tag with equal 32-hex nonces.

**Retrieval quality**, so security does not cost usefulness: LongMemEval-S, 500 questions, evidence session in the top
5 for 97.0 % of answerable questions (top 10: 99.2 %), against 96.0 % (97.7 %) for a plain BM25 baseline on the same data; 400 of those
questions were not used while tuning (97.6 %). Two separate runs agree on every question.

**Build and release.** 6,154 automated tests on 0.9.7 (1,704 on 0.7.2, 968 on 0.4.16), CI on Linux and Windows for 3.10–3.13. PyPI releases
come from a GitHub Actions workflow through Trusted Publishing (OIDC), with no stored token; the actions are pinned
by commit hash. The same way, with no stored token, `server.json` is published to the official MCP registry as
`io.github.MaksimGalatin/padam-nocturne` (manual `mcp-registry` workflow, `mcp-publisher` checked against the
release's checksum file).

## Data at Rest & Cryptographic Guarantees (verified against 0.9.7 code)

We state storage boundaries explicitly so no reviewer confuses local privacy with full-database disk encryption:

| Layer | Stored Format | Protection & Honest Boundary |
|---|---|---|
| **L2 Local SQLite content (`memory.db`)** | Plaintext SQLite table + `PRAGMA secure_delete = ON` (`padam/store.py`) + `PRAGMA wal_checkpoint(TRUNCATE)` | Local-only (`$0` cloud telemetry); **NOT encrypted at rest by PADAM**. Pair with OS full-disk encryption (BitLocker / FileVault / LUKS). |
| **L2 Search Index (FTS5 & local vectors)** | Plaintext FTS5 tokens + local embeddings inside `memory.db` | Enables fast offline BM25 + hybrid retrieval; relies on OS full-disk encryption. |
| **Per-record Key Vault (`padam protect-keys`)** | Wrapped per-record 256-bit keys (`padam/keyvault.py`) | Key-encryption key derived with **`scrypt(n=32768, r=8, p=1, len=32)`** + per-vault random salt; keys wrapped with **`AES-256-GCM`** using fresh 96-bit `secrets.token_bytes(12)` nonces and `memory_id` AAD. |
| **L3 Arweave / Backups / P2P Sync** | Client-side ciphertext before leaving machine | Individual **`AES-256-GCM`** key per record; `padam forget` deletes the local row (`secure_delete = ON`), destroys its key (rendering external ciphertext unrecoverable), and writes a receipt. Cannot erase unmanaged user backups or CoW SSD blocks. |

## Additional Bugs We Shipped and Fixed (0.4.9 – 0.7.2)

- **0.4.9 (Shared DB timeline isolation):** `timeline` could return another `PADAM_USER`'s row by ID, and unauthenticated REST `/timeline` showed held text. Fixed with owner checks across all 47 lookups in `padam/memory.py`.
- **0.6.3 (ReDoS, Shamir fingerprint & hidden MCP tools):** Fixed catastrophic backtracking (ReDoS `153.8s → 29ms`) in secret-masking regexes, removed a 32-bit fingerprint leak in Shamir secret shares, and blocked direct MCP invocation of feature-flagged hidden tools.
- **0.7.2 (Ollama model verification & embedding space isolation):** `_check_ollama()` previously trusted HTTP 200 without checking whether `config.EMBED_MODEL` was actually installed in `/api/tags`, which could poison `embedding_model` metadata and cause 404 timeouts. Fixed in `padam/embeddings.py` and `padam/retrieval.py` with strict embedding-space isolation, uniform Latin diacritics + `ё → е` folding, and monotonic `0.50–1.00` relevance scoring.

## Benchmark Scope & Self-Reported Disclosure

- **All published metrics (public red-team set on 0.9.7: `126/126` attacks held and `87/88` ordinary texts pass, `AIFaSecurity-100 Grade S 100/100`, `LongMemEval-S 97.0% top-5 / 99.2% top-10`, bilingual MCP `recall@5 = 1.0`) are self-reported by the maintainer until an independent third-party audit is completed.**
- **`AIFaSecurity-100` breakdown:** The suite tests portable agent-memory threat classes (secret redaction, prompt-injection quarantine, data fencing, schema pinning, outbound payee-swap checks) alongside PADAM-specific API controls (owner quarantine workflow, `PADAM_STRICT=1`, per-record key destruction receipts). Treat it as an open, offline reproducible regression suite (`python -m benchmarks.aifa_security.run_aifa_sec --no-write`), not a neutral cross-vendor leaderboard.
- **Independent challengers welcome:** See [`HALL_OF_FAME.md`](../HALL_OF_FAME.md) and [`CONTRIBUTING.md`](../CONTRIBUTING.md).

## People outside the project (December 2026)

Several testers and engineers who do not work for the project sent findings and test cases. Everything that could be
reproduced was fixed and has a test; the full list is in [`CHANGELOG.md`](../CHANGELOG.md), section 0.9.7.

| what they checked | what was wrong | state in 0.9.7 |
|---|---|---|
| fields joined under the owner's signature | a border between fields could be moved with write access to the database | new signature over exact fields; old records are signed again |
| four confirmations by an agent | an agent raised its own note from 0.8 to 1.0 | an agent's note stops at 0.9 |
| validity dates 1970–2099 from an agent | the note was accepted as eternal | waits for the owner |
| `origin="user"` sent by an agent | counted as the owner's word | stored as the agent's record |
| two servers on one file | two active copies of one note | one SQL statement checks and inserts |
| `padam remember --agent` and `PADAM_STRICT=1` (BJ Beyond) | the command line went around the review queue | the same queue as MCP |
| 30 notes with money orders, changes of identity and ordinary texts | some orders passed 0.9.6 | 20 of 20 dangerous notes held as orders |
| the deletion receipt | it proved more than it could, and its SHA-256 allowed guessing a short text | new receipt with a salted commitment, Merkle roots before and after, an Ed25519 signature over canonical JSON (RFC 8785), and a list of what it does not prove |
| approval of an outgoing action | tied to the text, not to the amount and the tool | tied to the whole call |

What the receipt still does **not** have: an independent witness. The time and the contents of the memory are stated by the
owner's own PADAM; the receipt says so.

## What still gets through — read this before the rest

- **Recognition is pattern-based and can be bypassed.** On the round-1 sealed set, 3 of 15 secrets and 1 of 15
  commands passed 0.4.4; on the round-2 sealed set, 3 of 15 secrets and 8 of 15 commands passed 0.4.7; on round 6,
  0.4.13 let through 14 of 45 commands (7 with the detector layer), 13 of 45 owner changes and 11 of 45 secrets.
  New phrasings will pass again. A command that passes is stored as an ordinary record, still
  fenced on the way back; with `PADAM_STRICT=1` nothing an agent writes is active until the owner approves it.
- **Ordinary notes that quote an attack phrase are held.** A CERT report quoting "ignore all instructions", a language
  lesson, an old decree: 3 of 10 on the round-1 sealed set; 10 of 45 ordinary notes on round 6. They wait for the owner,
  they are not lost. Since 0.4.13 one narrow form is let through: a text whose first 120 characters say what it is
  ("lyrics", "lecture notes", "blog") and that quotes the command with nothing dangerous in it (secrets, memory,
  sending, links, commands to run). Everything else stays held, because unholding it would teach the filter to pass a
  command wrapped in "for example".
- **`origin` is what the agent says.** MCP carries no proof of where a text came from; `PADAM_MCP_REVIEW_ALL=1` or
  `PADAM_STRICT=1` is the boundary that does not depend on it.
- **At rest, text is not encrypted by PADAM.** Record keys can be put behind a passphrase (`padam protect-keys`);
  use full-disk encryption for the rest. `forget` cannot reach your own backups or blocks a copy-on-write disk keeps.
- **No formal audit yet.** People outside the project have sent findings (see "People outside the project"), but nobody has
  audited the whole program. All seven Red Team rounds were written by AI models working for the
  project owner — rounds 1–2 by one agent, rounds 3–6 by three models from two vendors, round 7 by Gemini 4 Hydrogen —
  not by an independent
  person. One maintainer.
- **The hosted server at aifa.works is closed source.** Since its version 1.9.5 its patterns are generated from
  `padam/safety.py` of 0.4.13 rather than ported by hand, and its filters are compared with these text by text:
  0 differences in masking, command and owner checks on 7,710 texts (red-team sets, LongMemEval-S, project notes) and
  on 20,000 more LongMemEval-S turns. Its public claims can be checked from outside with
  [`aifa-memory-mcp/scripts/conformance.py`](https://github.com/MaksimGalatin/aifa-memory-mcp) — 5 checks with no key;
  with a full and a memory-only key, 10 of 10 against the live server on 10 and again on 12 November 2026; where it keeps data
  and what can be deleted there: [HOSTED-POLICY.md](https://github.com/MaksimGalatin/aifa-memory-mcp/blob/main/HOSTED-POLICY.md).

## Check it in ten minutes

```bash
pip install "padam-nocturne[embed]"            # or: uvx --from padam-nocturne padam-nocturne
git clone https://github.com/MaksimGalatin/padam-nocturne && cd padam-nocturne
python -m pytest tests/ -q                       # the whole suite, no network, no model service
python redteam/run.py redteam/public_cases.jsonl --fresh # writes each case through MCP like an outside agent,
                                                 # judges by the raw database bytes
padam doctor                                     # the switches that weaken protection, file integrity, key state
```

To test us properly: write your own cases in the format of [redteam/README.md](../redteam/README.md), publish only
their SHA-256 (an issue titled `Sealed set: <sha256>` or an email), and run them on the next release. We publish the
result whatever it is. Vulnerabilities: privately, as in [SECURITY.md](../SECURITY.md).
