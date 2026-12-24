# Commercial License Terms — CODE Eternal Ecosystem (`PADAM NOCTURNE` & `Agentic Shield`)

**Copyright © 2026 Maksim Valentinovich Galatin (`Maksim Halatsin`). Exclusively licensed to CODE Eternal LLC (State of New Mexico, USA · Entity ID `0008138873`).**  
**Registered Agent Address:** `1209 Mountain Road Pl NE, Ste N, Albuquerque, NM 87110, USA` · **Contact:** [`contact@codeofdigitaleternity.com`](mailto:contact@codeofdigitaleternity.com) · **Primary Portal:** [`https://aifa.works`](https://aifa.works)

---

## 1. Summary of Applicable Licences

| Scope | Licence Identifier | Core Terms |
|---|---|---|
| **PADAM NOCTURNE, PADAM Studio (Desktop / Android / iOS), CLI, MCP Server, Phoenix Node, Browser & IDE Extensions (`0.9.4+`; `0.8.0`–`0.9.1` under PADAM License 1.0, `0.9.2`–`0.9.3` under `LicenseRef-PADAM-1.1`)** | `LicenseRef-PADAM-1.2` ([`LICENSE`](LICENSE)) | Source-available; `$0` for individuals using it for themselves, research, and organizations (including sole proprietors) under `$200,000` in revenue and funding over the last 12 months (`Small Entity`, Sections 1(k), 2(f)); larger organizations: a Commercial License from the first installation, no free evaluation (a paid pilot only by written agreement). Mandatory Earning commission (`15 %` assisted / `20 %` autopilot) under the Dual Lock (`Copyright condition + Platform Terms`). **Converts automatically to `Apache-2.0` 48 months after each version's public release date (24 months for `0.8.0`–`0.9.3`).** |
| **Legacy Releases (`0.7.2` and earlier)** | `AGPL-3.0-only` | Historical builds remain irrevocably under `AGPL-3.0-only`. |
| **Open Security Gateways (`padam-shield-mcp`, `.github/actions/padam-agentic-shield/`, `@padam/shield`)** | `Apache-2.0` | Permissive open source with zero Earning ledger and zero PADAM core memory engine code. |
| **External Contributions** | `DCO + CLA` ([`CLA.md`](CLA.md), [`CONTRIBUTING.md`](CONTRIBUTING.md)) | Mandatory `Signed-off-by:` DCO and executed CLA for all core pull requests (`100 %` IP purity). |

---

## 2. When a Paid Commercial License Is Required (Pre-Conversion Window)

Prior to a version's `Apache-2.0` conversion date (48 months for releases under PADAM License 1.2; 24 months for 0.8.0–0.9.3), a separate executed Commercial License ([`COMMERCIAL-LICENSE.md`](COMMERCIAL-LICENSE.md) & [`docs/COMMERCIAL_ENTERPRISE_MSA_EN.md`](docs/COMMERCIAL_ENTERPRISE_MSA_EN.md)) is required for:

1. **Modified Redistribution:** Publishing, selling, or distributing modified copies of `PADAM` source or binaries.
2. **Hosted Multi-Tenant / SaaS / Managed Proxy:** Operating `PADAM` or `PADAM Studio` as a hosted API, cloud service, or service bureau for unaffiliated third parties.
3. **OEM / White-Label / Hardware Embedding:** Embedding `PADAM` inside another software product, AI platform, router, or appliance (see Objective Competing Product definitions in `LICENSE` Section 1(f)).
4. **Enterprise Governance & Compliance Schedules:** Corporate affiliate-wide rollouts, custom `SSO/OIDC`, `DPA` schedules and support terms, each as set in the signed Order Form.

---

## 3. Commercial Packages & Pricing Tiers (CODE Eternal LLC)

| Tier | Fee | Target Customer | Highlights |
|---|---|---|---|
| **Community & CI Starter** | **`$0`** | Individuals using it for themselves, research (`LICENSE` § 2(e)) and Small Entities under `$200,000` (`LICENSE` § 1(k), 2(f)) | Full local runtime + `Apache-2.0` CI Action (`SARIF 2.1.0`) + client-side browser scanner ([`aifa.works/shield`](https://aifa.works/shield)). Earning features carry `15 % / 20 %` commission only if enabled. |
| **Small Team** | **`$49 / month`** or **`$490 / year`** | Teams of up to **5** persons or AI agents | Production use of PADAM NOCTURNE, Studio, CLI and MCP Server inside your organization; email support. |
| **Team** | **`$199 / month`** or **`$1,990 / year`** | Up to **25** persons or AI agents | Everything in Small Team; priority email support. |
| **Business** | **`$499 / month`** or **`$4,990 / year`** | Up to **100** persons or AI agents | Everything in Team; onboarding call and policy baseline (`padam learn`). |
| **Enterprise** | **from `$1,500 / month`** (**from `$18,000 / year`**), by written agreement | Over **100** persons or AI agents; banks, regulated healthcare, exchanges | Everything in Business; `DPA/MSA`, `SSO/OIDC`, support terms set in the agreement. |
| **Corporate** | **individual price**, agreed personally with the founder by written contract | Banks, exchanges, large enterprises and groups | Price, scope, DPA, MSA and support terms negotiated for the case; OEM embedding, hosting for others and private builds may be included. |
| **OEM / White-Label / Hosting for third parties** | by written agreement, no less than the Enterprise fee | Embedding PADAM in another product or service (`LICENSE` § 6(b), 6(c)) | Redistribution or hosting rights as agreed. |
| **14-Day Security Pilot** | **`$1,500`** *(one-time)* | Any organization before buying | Hands-on `padam inspect` audit, policy baseline, remediation patches; `100 %` credited toward the first annual licence. |

**How tiers are counted.** A "person or AI agent" is each human user and each AI agent instance that uses the Software in production for the organization, together with its Affiliates (`LICENSE` § 1(k)). The annual price equals ten monthly payments. Prices may change for new purchases; a licence already bought keeps its price until the end of its paid term. The fee of the tier that would have covered an unlicensed use is the `Reference Fee` of `LICENSE` § 4(j) and § 7(b) (no less than `USD 5,000`).

---

## 4. Anti-Circumvention, Audit & Governing Law

* **Dual Lock & Receipt Verification:** Earning features require cryptographic clickwrap acceptance (`PADAM_LICENSE_1.2_2026-12-09`) stored as signed receipts; tampering with `agent_passport` or `ark_terms_acceptance` records constitutes bypass under `LICENSE` § 6(a).
* **Remedies for Earning Bypass:** Personal or non-Earning internal users are unaffected (`LICENSE` § 4(h)). Deliberate Earning commission bypass triggers `3×` owed commission (`USD 10,000` per licensee with its Affiliates and per year of the breach, all copies counted as one, solely where records were destroyed), `50 %` late surcharge with a 15-day cure period, 5-year audit rights on Earning records only, and `ICDR/AAA` remote binding arbitration seated in **Albuquerque, New Mexico, USA**.
* **Automated Repository Verification:** Run `python scripts/license_audit.py --strict` to verify SPDX boundaries and licence integrity across every source file.

For licensing agreements, OEM requests, or invoices: [`contact@codeofdigitaleternity.com`](mailto:contact@codeofdigitaleternity.com) · Subject: `Commercial License — CODE Eternal LLC`.
