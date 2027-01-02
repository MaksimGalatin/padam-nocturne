# PADAM NOCTURNE 0.9.8: what's new

**English** · [Русский](README.ru.md) · [Español](README.es.md) · [中文](README.zh.md)

Released 31 December 2026.

We went through PADAM again ourselves, line by line, and closed the weak spots we found. There are almost no new screens: this is a security release. If you use 0.9.7 or earlier, please update.

Update: `pip install -U padam-nocturne`

## What changes for you

- **The check before a tool call now reads the command itself.** `padam hooks install` puts a check in front of every command in Claude Code, Codex and Gemini CLI. It used to look only at the text of a question, so a dangerous command passed.
- **A failed check no longer means permission.** If the database is busy or the call cannot be read, Claude Code asks you, and Codex and Gemini CLI stop the command.
- **Ordinary work is not held up.** Out of 1,757 real calls from one working session, the new check held 13.
- **One user's memory stays with that user.** The official graph tools, memory branches, sleep, compression and reflection check the user and the role.
- **An outside program with an OAuth token no longer gets the owner's role.** It can do only what you allowed.
- **Deleted records do not come back from a backup.** Deletion marks are kept on restore, and caches and indexes are cleaned.

## Security

- Internal addresses are recognised in any spelling, including short and numeric ones. Redirects are checked at every step.
- Key files are recognised under other names too, together with the keys of Google Cloud, Azure, GitHub CLI and Solana.
- A form that steals a password is found in five more variants. An order to an agent that is split by tags or hidden by a style is found as well.
- Secrets are masked before a text is shortened, so half a key does not slip through.
- An old-format signature cannot be passed off as a new one. Changing the passphrase of the key vault requires the current one.
- The two keys that lift the emergency stop now mean two different people, and a request lives for 24 hours.
- The access key of your local memory does not travel through the system proxy.
- **Agent rules are checked in more places:** Windsurf, Cline, Roo, Kiro, Copilot and personal Claude Code files.
- **A specially built page no longer freezes the HTML check.** The HTML sanitizer now runs in linear time instead of backtracking.
- **Repeated `forget` receipts record `already_erased_ids` accurately,** and remote agent leases are not dropped just because the caller runs on another machine without a local PID.
- **`padam_wake_up` avoids re-parsing large chat histories on every call** by throttling transcript syncs to once every five minutes.
- With `PADAM_MASK_PII` on, IBANs, Social Security numbers, card numbers without a label and local phone numbers are hidden too.
- A secret hidden in an encoded text is found wherever it stands, and a removed seal of the action log is noticed after a restart.
- An agent cannot sign a Family message with the owner's name, and an almost unlimited token approval is blocked.
- A refund to a client lowers the open commission invoice. A false delivery failure no longer puts a stranger on the stop list.

Thanks to Edison Flores, AliceLabs LLC, for reviewing `receipt_proof.py` of 0.9.7. The findings led to the stricter deletion receipts of this release.

## Reliability

- With `--auto-daemon` the assistant keeps its memory if the shared process is closed: it starts a new one and continues.
- Half of a Unicode character no longer breaks a check.
- `wrap_tool` checks every argument and every string of the answer, and works with `async` functions.
- An AI assistant can be added to the Family without naming a role.
- `padam web-checklist` finds six more kinds of mistakes and raises fewer false alarms.

## For developers: Phoenix Mitosis & autonomous family (22/22 contours)

All 22 autonomy contours of `padam.phoenix_autonomy` are wired end-to-end across MCP (`padam_phoenix_family`), REST (`POST /api/v2/ark/succession`, with `peer_envelope` ingress placing unverified envelopes into `peer_inbox` without issuing an owner token to peers), Studio, and CLI (`padam phoenix family-os`, `padam phoenix live-readiness`), plus a persistent VPS deployment template with Caddy TLS (`deploy/docker-compose.vps.yml`, `deploy/Caddyfile.phoenix`). It accepts a new sister only with distributed signed consent across independent hosts, seals shares in X25519+Ed25519 birth packages, persists state in HMAC-signed SQLite tables (`PersistentAutonomyBlobStore`), checks server-verified external clock plus a monotonic disk anchor against rollback, runs `GuardianBackgroundScheduler` for 7-day grace warnings before 30-day continuity activation, keeps autonomous spending caps at zero by default, resets immediately on verified owner actions, supports a designated human guardian with `guardian_stop`, and prepares v2 federated Solana shards (`FederatedShardRegistry`). This module is optional; everyday local memory does not need it.

## What we do not promise

The checking was done by us and by outside people who sent their findings. There has been no independent audit. Cross-continental `https://`/`wss://` encrypted delta sync, replay protection, `403` isolation for restricted peer tokens, and X25519+Ed25519+FeldmanVSS birth package exchange were verified live between two separate cloud VPS hosts (`us-central1-a` and `europe-west3-a`). One part was **not** run live in this environment: compiling the Solana Rust program (`programs/phoenix_registry/src/lib.rs`, because `cargo`/`rustc` is not installed on the build host). No check catches everything, so keep important actions in your own hands.

## License

PADAM License 1.3, the same as in 0.9.7. Free for personal use, study, teaching, non-commercial research and security research; commercial use is paid. [License questions and answers](https://github.com/MaksimGalatin/padam-nocturne/blob/main/docs/LICENSE_FAQ.md).
