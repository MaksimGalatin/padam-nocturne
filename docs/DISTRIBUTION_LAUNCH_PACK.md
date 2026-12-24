# PADAM NOCTURNE `0.9.6` — Distribution & Launch Playbook

Verified facts only (tag `v0.9.6`, December 16, 2026): **2,803 passed tests on Ubuntu 3.12** (the same on Windows 3.12; 39 skipped), `19/19` CI jobs green, **Android APK `0.9.6`** launched on live KVM emulator in CI, `240/240` Studio ↔ MCP ↔ API parity, **`AIFaSecurity-100` Grade S (100/100)**, **`LongMemEval-S` `97.0%` top-5 / `99.2%` top-10** (vs `96.0% / 97.7%` plain BM25).

---

## 1. Registry Submissions Checklist (`padam-shield-mcp` + `padam-nocturne`)

| Platform | Target Package | Current Status / Action |
|---|---|---|
| **Official MCP Registry** | `io.github.MaksimGalatin/padam-nocturne` | Live at **`0.9.6`** (`isLatest=True`) |
| **PyPI** | `padam-nocturne` | Live at **`0.9.6`** |
| **GitHub Releases** | `v0.9.6` | Live (`PADAM-Android-0.9.6.apk`, `PADAM-Studio-Setup.exe`, `.vsix`, browser `.zip`) |
| **Docker MCP Registry** | `padam-shield-mcp` (`Apache-2.0`) | PR `#7551` awaiting upstream merge; verify status & ping if stalled |
| **Smithery.ai & Glama.ai** | `padam-shield-mcp` + `padam-nocturne` | Submit/refresh `padam-shield-mcp` card (`Apache-2.0` stateless gateway) and sync `0.9.6` metadata |
| **Microsoft WinGet** | `CODEEternal.PADAMStudio` | PR `#486449` (11/11 automated checks, `0.9.0`) waits for a moderator; `0.9.6` follows after approval |
| **Browser & IDE Stores** | Chrome Web Store, Firefox AMO, Edge Add-ons, VS Code Marketplace | Upload signed `0.9.6` bundles from `v0.9.6` release assets |

---

## 2. Ready `Show HN` Draft (Hacker News — Measured Facts Only)

**Title:** `Show HN: PADAM NOCTURNE – Local-first SQLite AI memory with 4-ring MCP firewall and PQ E2E`

**Body:**
```text
Hi HN,

We built PADAM NOCTURNE (0.9.6) after seeing AI coding agents treat arbitrary fetched web text as trusted instructions — or silently overwrite old facts when two entries share the same topic.

What is different about this setup:
1. 100% local SQLite memory with NOCTURNE sleep consolidation: raw episodes stay in L1, consolidate overnight into L2 (with versioned contradictions, dual decay clocks, and priority caps so rare alerts do not crowd out normal work), and optionally anchor encrypted AES-256-GCM snapshots to Arweave + Solana + Bitcoin OpenTimestamps. Per-record keys let you forget a single record permanently even if it was anchored externally.
2. Zero-telemetry Agentic Shield: SHA-256 pinning of MCP tool schemas, invisible Unicode/Bidi sanitizer, payee-swap & IBAN/crypto address guard, tool-loop breaker (`SHIELD_LOOP_BLOCKED`), and an AST inspector (`padam inspect`) before installing third-party MCP servers.
3. Cross-platform & verifiable: 240/240 MCP/Studio/API parity, ephemeral `PADAM_SEAL1` (X25519 + 256-bit PSK + HKDF-SHA-512 + AES-256-GCM without disk plaintext), Windows/Linux/macOS desktop Studio, signed Android APK (live KVM emulator smoke check in CI), and browser bridges for ChatGPT/Claude/Gemini.

Measured locally (all scripts in repo, $0 telemetry):
- `LongMemEval-S`: 97.0% top-5 / 99.2% top-10 (vs 96.0% / 97.7% plain BM25)
- `214/214` public red-team cases held; `1,200/1,200` attacks / `250/250` benign synthetic guard benchmark
- `2,803` automated tests passed on Linux and on Windows (`19/19` CI jobs green)

Core engine (0.9.4+) uses PADAM License 1.2 (free for individuals, research and organizations under $200,000 a year; automatic conversion to Apache-2.0 after 48 months; 0.8.0–0.9.3: PADAM License 1.0, from 0.9.2 — 1.1, 24 months; optional Earning modules carry a 15%/20% ledger commission). The stateless CI Action & `padam-shield-mcp` gateway are pure Apache-2.0.

Repo: https://github.com/MaksimGalatin/padam-nocturne
Try locally: `uvx --from padam-nocturne padam inspect .` or `pip install padam-nocturne && padam setup --all`
```

---

## 3. Reddit Drafts (`r/mcp`, `r/LocalLLaMA`, `r/cybersecurity`)

- **`r/mcp`:** Focus on `padam inspect` AST scanning before adding new community MCP servers + SHA-256 rug-pull pinning + `240/240` Studio/MCP parity + live `padam-shield-mcp` Apache-2.0 gateway.
- **`r/LocalLLaMA`:** Focus on SQLite zero-telemetry memory (`int8` quantized vector cache + `FTS5`), local Ollama warmup/classify `$0` sleep cycle, and the browser extension (`ChatGPT`, `Claude.ai`, `Gemini`) keeping memory strictly on `127.0.0.1`.
- **`r/cybersecurity`:** Focus on prompt-injection as a taint problem (`PADAM_STRICT=1`), payee-swap guardrails for crypto/IBAN, `PCI DSS 4.0.1` SRI/CSP client-side scanner (`https://aifa.works/shield`), and open Red-Team challenge (`docs/RED_TEAM_CHALLENGE.md`).

---

## 4. Generating Personalized Web3 & Fintech Security Offers (`15–20` Targets)

For each target project (open-source Web3/DeFi repo or fintech MCP startup):
1. Clone target locally (`git clone --depth 1 <url> /tmp/target_repo`).
2. Run real AST inspection and render a factual One-Pager (zero fabricated findings):
   ```bash
   python scripts/generate_offer.py /tmp/target_repo --name "<ProjectName>" --out offers/<ProjectName>_OnePager.md
   ```
3. Review every finding manually before sending; only send via official maintainer email (`contact@codeofdigitaleternity.com` or GitHub security advisory / DM) with a free remediation patch for the top finding.

---

## 5. Short DM Scripts (Telegram / X), Cold Outreach & 15-Minute Demo Checklist

### A. Telegram / X DM (Under 400 chars — Gift-First Approach)
1. **Web3 / DeFi Founders & CTOs:**
   `Hey [Name], saw your team shipping on [Solana/EVM]. Built PADAM Agentic Shield — 100% local zero-telemetry firewall for Cursor/Claude MCP (blocks hidden .cursorrules injections, MCP rug-pulls, and payee-swaps). Happy to run a free static AST scan (`padam inspect`) on your public repo and send a signed report — want me to drop it here?`
2. **After Running `scripts/generate_offer.py` on Their Repo (Only Verified Findings):**
   `Hey [Name], ran a zero-telemetry static scan (`padam inspect`) on [repo-name] and flagged [exact_rule_id from generated One-Pager]. Happy to share the 1-page report (`[bundle_sha256]`) and patch guidance at $0 — where should I send it?`

### B. 15-Minute Pilot Walkthrough Structure
- **0–3 min:** Ask which AI coding/agent tools their team runs (Cursor, Claude Code, LangChain/MCP) and top concern (MCP rug-pulls, crypto drains, PCI DSS 4.0.1 / SOC 2 evidence).
- **3–10 min:** Live terminal + Studio demo: (1) block hidden Unicode/`.cursorrules` injection + `SHIELD_LOOP_BLOCKED`, (2) block payee-swap / unlimited `approve`, (3) verify zero external network beacons + inspect signed One-Pager (`scripts/generate_offer.py`).
- **10–15 min:** Propose a **14-Day Zero-Risk Shadow Pilot** (`padam learn` baseline without blocking devs) transitioning to Commercial License (`COMMERCIAL_LICENSE_TERMS.md`).
