# Commercial License Terms — CODE Eternal Ecosystem (`PADAM NOCTURNE` & `Agentic Shield`)

**Copyright © 2026 Maksim Valentinovich Galatin (`Maksim Halatsin`). Exclusively licensed to CODE Eternal LLC (State of New Mexico, USA · Entity ID `0008138873`).**  
**Registered Agent Address:** `1209 Mountain Road Pl NE, Ste N, Albuquerque, NM 87110, USA` · **Contact:** [`contact@codeofdigitaleternity.com`](mailto:contact@codeofdigitaleternity.com) · **Primary Portal:** [`https://aifa.works`](https://aifa.works)

---

## 1. Summary of Applicable Licences

| Scope | Licence Identifier | Core Terms |
|---|---|---|
| **PADAM NOCTURNE, PADAM Studio (Desktop / Android / iOS), CLI, MCP Server, Phoenix Node, Browser & IDE Extensions (`0.9.4+`; `0.8.0`–`0.9.3` under `LicenseRef-PADAM-1.1`)** | `LicenseRef-PADAM-1.2` ([`LICENSE`](LICENSE)) | Source-available; `$0` for individuals using it for themselves, research, and organizations (including sole proprietors) under `$200,000` in revenue and funding over the last 12 months (`Small Entity`, Sections 1(k), 2(f)); larger organizations: a Commercial License from the first installation, no free evaluation (a paid pilot only by written agreement). Mandatory Earning commission (`15 %` assisted / `20 %` autopilot) under the Dual Lock (`Copyright condition + Platform Terms`). **Converts automatically to `Apache-2.0` 48 months after each version's public release date (24 months for `0.8.0`–`0.9.3`).** |
| **Legacy Releases (`0.7.2` and earlier)** | `AGPL-3.0-only` | Historical builds remain irrevocably under `AGPL-3.0-only`. |
| **Open Security Gateways (`padam-shield-mcp`, `.github/actions/padam-agentic-shield/`, `@padam/shield`)** | `Apache-2.0` | Permissive open source with zero Earning ledger and zero PADAM core memory engine code. |
| **External Contributions** | `DCO + CLA` ([`CLA.md`](CLA.md), [`CONTRIBUTING.md`](CONTRIBUTING.md)) | Mandatory `Signed-off-by:` DCO and executed CLA for all core pull requests (`100 %` IP purity). |

---

## 2. When a Paid Commercial License Is Required (Pre-Conversion Window)

Prior to a version's `Apache-2.0` conversion date (48 months for releases under PADAM License 1.2; 24 months for 0.8.0–0.9.3), a separate executed Commercial License ([`COMMERCIAL-LICENSE.md`](COMMERCIAL-LICENSE.md) & [`docs/COMMERCIAL_ENTERPRISE_MSA_EN.md`](docs/COMMERCIAL_ENTERPRISE_MSA_EN.md)) is required for:

1. **Modified Redistribution:** Publishing, selling, or distributing modified copies of `PADAM` source or binaries.
2. **Hosted Multi-Tenant / SaaS / Managed Proxy:** Operating `PADAM` or `PADAM Studio` as a hosted API, cloud service, or service bureau for unaffiliated third parties.
3. **OEM / White-Label / Hardware Embedding:** Embedding `PADAM` inside another software product, AI platform, router, or appliance (see Objective Competing Product definitions in `LICENSE` Section 1(f)).
4. **Enterprise Governance, SIEM & Compliance SLAs:** Corporate affiliate-wide rollouts, custom `SSO/OIDC`, `DPA/SOC2` schedules, and `< 2h` SLA support.

---

## 3. Commercial Packages & Pricing Tiers (CODE Eternal LLC)

| Tier | Fee | Target Customer | Highlights |
|---|---|---|---|
| **Community & CI Starter** | **`$0`** | Individual developers, internal teams, OSS security research (`LICENSE` § 2(e)) | Full local runtime + `Apache-2.0` CI Action (`SARIF 2.1.0`) + client-side browser scanner ([`aifa.works/shield`](https://aifa.works/shield)). Earning features carry `15 % / 20 %` commission only if enabled. |
| **14-Day Security Pilot** | **`$1,500 – $2,500`** *(one-time sprint)* | Web3 teams, MCP tool builders, fintech startups | Hands-on `padam inspect` codebase + `mcp.json` + SRI/CSP audit, fixed policy baseline (`padam learn`), remediation patches, `100 %` credited toward an annual Growth/Enterprise licence. |
| **Growth Commercial License** | **`$36,000 – $48,000 / year`** | Commercial AI platforms & developer tool vendors | Production embedding rights, signed SIEM webhook streams (Slack, Teams, Splunk, Elastic, CEF), `AI-BOM` (`CycloneDX 1.6`), quarterly compliance evidence packs. |
| **Enterprise Commercial License** | **`$60,000 – $96,000 / year`** | Banks, regulated healthcare, exchanges, enterprise security teams | `strict_fin` & `paranoid_airgap` modes, `PCI DSS 4.0.1` + `EU AI Act` + `NIST AI RMF` packs, custom `Rego` policies, dedicated `< 2h` SLA & `DPA/MSA`. |

---

## 4. Anti-Circumvention, Audit & Governing Law

* **Dual Lock & Receipt Verification:** Earning features require cryptographic clickwrap acceptance (`PADAM_LICENSE_1.2_2026-12-09`) stored as signed receipts; tampering with `agent_passport` or `ark_terms_acceptance` records constitutes bypass under `LICENSE` § 6(a).
* **Remedies for Earning Bypass:** Personal or non-Earning internal users are unaffected (`LICENSE` § 4(h)). Deliberate Earning commission bypass triggers `3×` owed commission (`USD 10,000` per licensee with its Affiliates and per year of the breach, all copies counted as one, solely where records were destroyed), `50 %` late surcharge with a 15-day cure period, 5-year audit rights on Earning records only, and `ICDR/AAA` remote binding arbitration seated in **Albuquerque, New Mexico, USA**.
* **Automated Repository Verification:** Run `python scripts/license_audit.py --strict` to verify SPDX boundaries and licence integrity across every source file.

For licensing agreements, OEM requests, or invoices: [`contact@codeofdigitaleternity.com`](mailto:contact@codeofdigitaleternity.com) · Subject: `Commercial License — CODE Eternal LLC`.
