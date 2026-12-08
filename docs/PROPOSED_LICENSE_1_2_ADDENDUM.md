<!-- SPDX-License-Identifier: LicenseRef-PADAM-1.2 -->
# Proposed Hardening Addendum for PADAM LICENSE 1.2 (Draft for Founder & Legal Review)

> **Status (2026-12-08):** Items 1 (core-engine boundary, Section 1(i)), 2 (commission at any sales stage, Section 4(b)) and the OEM part of item 3 (Section 6(c)) are incorporated into the `PADAM LICENSE 1.2` draft in the `license-1.2` branch. The permanent exclusion of modules from Apache conversion is not adopted. Original text below.
>
> **Status:** Draft recommendations compiled on 2026-12-07 for Maksim Galatin (CODE Eternal LLC) & legal counsel review prior to releasing `v0.9.4` / `PADAM LICENSE 1.2`. Current binding license remains [`../LICENSE`](../LICENSE) (`PADAM LICENSE 1.1`, finalized 2026-12-03).

## Three Specific Loopholes to Close in `PADAM LICENSE 1.2`

1. **Strict Architectural Boundary Clause (`Core Engine` vs. `Thin Client Adapters`)**
   - *Gap:* Moving or copying core detection modules (`padam/shield/*`, `sealed_chat.py`, Nocturne/REM memory pipelines) into Apache-2.0 wrapper folders (`.github/actions/padam-agentic-shield/` or `packages/padam-shield-js/`) must not allow license laundering into Apache-2.0.
   - *Proposed Rule:* Explicit covenant stating that Apache-2.0 applies solely to minimal CLI/protocol wrapper entrypoints; any Core Engine logic or signature rules remain governed by `PADAM LICENSE` regardless of directory or bundle location (already enforced technically in `scripts/license_audit.py`).

2. **Anti-Split Monetization Protection (`Earning Features` 15% / 20% Fee)**
   - *Gap:* A party could use PADAM discovery, lead scoring, or outreach modules and manually copy the final message outside PADAM to avoid attribution.
   - *Proposed Rule:* Fee attribution applies whenever Earning Features contribute at any funnel stage (discovery, lead verification, proposal drafting, negotiation, or delivery).

3. **Explicit On-Premise OEM / Appliance Restriction & Delayed Conversion Scope**
   - *Proposed Rule:* Clarify prohibition on bundling/pre-installing PADAM inside commercial on-premise appliances/SDKs without an OEM agreement, and review with counsel whether Enterprise IAM/Monetization modules (`terms_gate`, `iam_oidc`, `timelock_quorum`) should remain permanently excluded from delayed Apache-2.0 conversion while core community engines continue converting after the agreed window (`24` vs `36` months — decision by Founder & Counsel).
