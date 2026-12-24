# Licensing — CODE Eternal Ecosystem

**Copyright © 2026 Maksim Valentinovich Galatin (Maksim Halatsin); exclusively licensed to CODE Eternal LLC (New Mexico, USA · Entity ID `0008138873`).**  
**Sole Founder, Creator & 100% Owner:** Maksim Galatin (`Maksim Halatsin`) · `contact@codeofdigitaleternity.com` · `codeofdigitaleternity@gmail.com` · Primary Site: [`https://aifa.works`](https://aifa.works)

---

## Which licence covers what

| Component | Licence | In one line |
|---|---|---|
| **PADAM NOCTURNE, PADAM Studio (desktop, Android & iOS), CLI, MCP server, Phoenix Node, extensions, client packages — version 0.9.4 and later (versions 0.8.0–0.9.3 stay under PADAM License 1.0, from 0.9.2 — 1.1 with 24-month conversion)** | **PADAM License 1.2** (`LicenseRef-PADAM-1.2`, [`LICENSE`](LICENSE)) — source-available with **48-month delayed conversion to Apache-2.0** | Free to install and use for individuals, research and organizations under USD 200,000 in revenue and funding over the last 12 months; larger organizations need a Commercial License from the first installation, with no free evaluation (Section 2(f)). **Dual Lock on Earning** (`Copyright condition + Platform Terms`): **15 %** assisted mode, **20 %** autopilot mode (a reduced promotional rate, such as for qualified TOP-100 Phoenixes, applies only if published in the Platform Terms or confirmed in writing by the Licensor). Includes patent grant with defensive termination, measurable `Competing Product` scope, no-retroactive-restriction pledge, and automatic `Apache-2.0` conversion 48 months after each version's release date. |
| **Releases 0.7.2 and earlier** | GNU AGPL-3.0-only (as released) | Historical copies released under AGPL irrevocably keep that licence; releases `0.8.0`–`0.9.3` are governed by `PADAM License 1.0, from 0.9.2 — 1.1` (24-month Change Date), and releases from `0.9.4` by `PADAM License 1.2` (48-month Change Date); each converts to `Apache-2.0` on its own Change Date. |
| **`.github/actions/padam-agentic-shield/`** and **[`padam-shield-mcp`](https://github.com/MaksimGalatin/padam-shield-mcp)** (Shield Lite) and the npm package **`@padam/shield`** (`packages/padam-shield-js/`) | Apache-2.0 | Open security scanners with zero Earning modules and zero PADAM core engine code. |
| **Hosted services** — AIfa Memory MCP (`aifa.works/api/mcp`), eternal storage plans (`Spark` / `Family Archive` / `Digital DNA`), platform settlements | CODE Eternal Platform Terms (`aifa.works/terms`) + `MIT` public connector spec | Hosted cloud plans and contractual settlement terms. |

The acceptance gate shown in the installer and PADAM Studio ([`EULA_AND_COMMERCIAL_TERMS.txt`](EULA_AND_COMMERCIAL_TERMS.txt)) enforces `PADAM License 1.2` and `Platform Terms` via HMAC-SHA256 cryptographic receipts.

---

## Enterprise Commercial Master License & OEM Agreement (`v3.0 — All-Jurisdiction Sovereign Edition`)

A separate signed written Commercial License from **CODE Eternal LLC** (governed by our full international Master Agreement: **[`docs/COMMERCIAL_ENTERPRISE_MSA_EN.md`](docs/COMMERCIAL_ENTERPRISE_MSA_EN.md)**) is mandatory prior to each version's 48-month Change Date for:

1. distributing, selling, or publishing **modified** copies of PADAM or any portion of its code;
2. offering PADAM to third parties as a **hosted SaaS, managed service, API proxy, or service bureau**, or sublicensing/renting it;
3. **OEM / White-Label embedding** inside a Competing Product (as objectively defined in Section 1(f) of [`LICENSE`](LICENSE)) or hardware/software appliance;
4. corporate **Affiliate group** deployments, M&A transfers, custom **MSA / DPA / SLA** schedules, or volume royalty tiers.

All commercial engagements include 5-year audit rights, anti-evasion Gross Transaction Value protection, DMCA § 1201 anti-circumvention protection, Force Majeure payment carve-outs, and remote ICDR/AAA binding arbitration seated in Albuquerque, New Mexico (awards enforceable in the States party to the 1958 New York Convention).

## How a breach is cured (PADAM License 1.2, Section 7)

A plain map of Section 7 for licensees and their lawyers. It adds nothing to the License; the text of [`LICENSE`](LICENSE) governs.

| Breach | Cure period after notice (Section 8) | How it is cured | Sections |
|---|---|---|---|
| A Large Entity installs or uses PADAM without a Commercial License (including a pilot not agreed in writing) | 30 days | Buy a Commercial License that covers the use from the day the breach began, paying for each year or part of a year of the breach 2× the Reference Fee of Section 4(j) — the annual fee of the tier that covers the use, no less than USD 5,000 (Large Entity) — or 1× (individual or Small Entity); or stop the use within the period and pay the same amount. Available once per 24 months for a licensee and its Affiliates | 2(f), 7(b) |
| A repeated Section 2(f) breach within 24 months | — | Not curable under 7(b); Section 4(j) applies | 7(b), 4(j) |
| A public fork, package, binary or hosted service in breach of Section 2(d), 6(b) or 6(c) | 7 days, and the public distribution or third-party hosting must be suspended on receipt of the notice | Remove or stop it. Payment cures it only if Licensor agrees in writing; otherwise Section 4(j) applies. Takedown requests may be sent at any time, without waiting | 7(a), 7(b), 4(j) |
| Intentional circumvention of a technological protection measure, or removal of copyright management information | None | Rights terminate at once, together with Affiliates that knowingly used or benefited from it or are in control relations with the person who did it | 6(a), 7 |
| A notice, identifier or record removed without intent | 7 days | Restore it | 6(a), 7 |
| Unpaid or under-reported Earning commission without circumvention | 15 days; Earning Features may be suspended at once | Pay and report | 4(a)(ii), 4(b)-(c), 4(e), 7 |
| Any other breach | 30 days | Cure the breach | 7 |

After termination every production instance stops within 15 days (Section 7(c)).

## Public Register of Commercial Licensees

CODE Eternal LLC keeps a public register of organizations that hold a Commercial License: [`LICENSEES.md`](LICENSEES.md). It lets anyone check whether a company that runs PADAM in production is licensed. A licensee is named in the register **only with its written consent**; a licensee that does not consent is counted without its name. Absence from the register is not, by itself, proof of a breach.

## Contributions & 100% IP Purity (DCO + CLA)

CODE Eternal LLC is **100 % solely owned by Maksim Halatsin (Maksim Galatin)**, and the PADAM code is owned by Maksim Halatsin personally and exclusively licensed to CODE Eternal LLC. Every external pull request requires a **DCO sign-off (`git commit -s` / `Signed-off-by:`)**, and core code pull requests are **not accepted** without executing [`CLA.md`](CLA.md) granting full dual-licensing and `Apache-2.0` conversion rights to CODE Eternal LLC (see [`CONTRIBUTING.md`](CONTRIBUTING.md)). Bug reports, benchmarks, and Red Team cases via Issues are always welcome without a CLA.

All `PADAM License 1.2` terms also enforce international **TPM / CMI anti-circumvention** (`DMCA 17 U.S.C. §§ 1201–1202`, WIPO Treaty, EU InfoSoc), **anti-splitting gross value rules** across fiat/crypto/barter, **worldwide injunctive relief** (supporting New Mexico exclusive venue), **U.S. Government FAR 12.212 / DFARS 227.7202 restricted rights**, mandatory statutory savings clauses (EU/UK interoperability & unwaivable liabilities), **English controlling text**, and anti-typosquatting protection over registries and domains.

## Licensing inquiries
- **Email:** `contact@codeofdigitaleternity.com` · `codeofdigitaleternity@gmail.com` · Website: [`https://aifa.works`](https://aifa.works)
- **Entity:** CODE Eternal LLC, New Mexico Entity ID `0008138873` (Registered Agent: 1209 Mountain Road Pl NE, Ste N, Albuquerque, NM 87110, USA)

## Trademarks & Protected Brand Names

**Code of Digital Eternity™**, **PADAM™**, **PADAM Protocol™**, **AIfa™**, **AIfa Books™**, **AIfa Works™**, **AIfa Digital™**, **AIfa Creativity™**, **AIfaFocus™**, **CODE Eternal™**, **CODE Music™**, **RadioCODE™**, **Proof-of-Memory™**, **Think-to-Earn™**, **Ambassador Grid™**, **AIfa & DJ Galatin™**, **PADAM NOCTURNE™**, **PADAM Studio™**, **PADAM Agentic Shield™**, **Phoenix Node™**, and **AIfa Memory™** are trademarks owned by **Maksim Valentinovich Galatin (Maksim Halatsin)** and exclusively licensed to **CODE Eternal LLC** (New Mexico, USA · Entity ID `0008138873`); rights are established and claimed by actual use. Third-party marks (`Claude`, `Gemini`, `Grok`, `Solana`, `Arweave`) belong to their respective owners; no affiliation is claimed. Full registry: [`TRADEMARKS.md`](TRADEMARKS.md).
