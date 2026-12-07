# SPDX-License-Identifier: LicenseRef-PADAM-1.1
# -*- coding: utf-8 -*-
"""Генератор честного персонального B2B / Web3 One-Pager оффера строго по результатам `padam inspect`."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from padam.shield.inspect_mcp import inspect_mcp_package  # noqa: E402


def render_one_pager(
    report: dict,
    *,
    project_name: str,
    contact_email: str = "contact@codeofdigitaleternity.com",
) -> str:
    """Формирует проверяемый One-Pager Markdown по реальному отчёту `inspect_mcp_package`."""
    counts = report.get("counts") or {}
    findings = report.get("findings") or []
    top_findings = findings[:5]

    lines = [
        f"# Security & MCP Inspection One-Pager: {project_name}",
        "",
        f"> Automated zero-telemetry static inspection via **PADAM Agentic Shield** (`padam inspect`, {report.get('files_scanned', 0)} files scanned in {report.get('elapsed_ms', 0)} ms).",
        "",
        "## 1. Measured Snapshot",
        f"- **Risk Grade:** `{report.get('risk_grade', 'UNKNOWN')}` (`block_install={report.get('block_install')}`)",
        f"- **Findings:** Critical `{counts.get('critical', 0)}` · High `{counts.get('high', 0)}` · Medium `{counts.get('medium', 0)}` · Total `{counts.get('total', 0)}`",
        f"- **Bundle Integrity SHA-256:** `{report.get('bundle_sha256', '')}`",
        "",
        "## 2. Top Verified Findings",
    ]
    if not top_findings:
        lines.append("- No static AST, secret-leakage, or suspicious package issues flagged by the baseline inspection rules.")
    else:
        for idx, f in enumerate(top_findings, 1):
            lines.append(
                f"{idx}. **`[{str(f.get('severity', 'info')).upper()}] {f.get('rule_id')}`** at `{f.get('file')}:{f.get('line')}` — {f.get('detail')}"
            )

    lines.extend([
        "",
        "## 3. Recommended Zero-Telemetry Hardening (Free + Optional 14-Day Pilot)",
        "- **Step 1 (Free today):** Run `.github/actions/padam-agentic-shield/` (`Apache-2.0`, SARIF 2.1.0) on pull requests and pin MCP tool schemas with `padam shield inspect`.",
        "- **Step 2 (Free express check):** Verify public scripts & CSP/SRI (`PCI DSS 4.0.1`) locally at [`https://aifa.works/shield`](https://aifa.works/shield).",
        "- **Step 3 (14-Day Security Pilot — $1,500–$2,500, optional):** Custom `.policy.yaml` baseline (`padam learn`), payee-swap / IBAN / Solana guardrails, and signed proof-of-execution chains (`100%` credited toward an annual Commercial License by **CODE Eternal LLC**).",
        "",
        f"Prepared by CODE Eternal LLC (New Mexico Entity ID `0008138873`) · Contact: `{contact_email}`",
    ])
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate an honest One-Pager security offer from `padam inspect`.")
    parser.add_argument("target", help="Путь к локальному клону целевого репозитория")
    parser.add_argument("--name", default="", help="Название проекта (по умолчанию имя папки)")
    parser.add_argument("--out", default="", help="Путь для сохранения Markdown-оффера (иначе stdout)")
    parser.add_argument("--json", action="store_true", help="Вывести также JSON-метрики")
    args = parser.parse_args(argv)

    target_path = Path(args.target).resolve()
    rep = inspect_mcp_package(target_path)
    proj = args.name.strip() or target_path.name
    md = render_one_pager(rep, project_name=proj)

    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(md, encoding="utf-8")
    if args.json:
        print(json.dumps({"ok": True, "project": proj, "counts": rep["counts"], "out": args.out or None}, ensure_ascii=False))
    elif not args.out:
        print(md)
    else:
        print(f"Generated One-Pager for {proj} -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
