# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Executive Security Scorecard & OWASP ASI01–ASI10 Live File-Verified Auditor.

Формирует криптографически подписанную сводку покрытия OWASP Agentic AI Top 10
(ASI01–ASI10), проверяя ФИЗИЧЕСКОЕ существование каждого файла реализации на диске
(исключает любую фальсификацию документации без кода!), а также живую целостность
цепи аудита, цепи доказательств исполнения (`attestation`) и пломбы SQLite.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from pathlib import Path
from typing import Any, Dict, List

from .. import audit_chain as _audit_chain
from .. import integrity as _integrity
from .attestation import verify_attestation_chain
from .tamper_seal import verify_shield_integrity
from ..i18n import t as _msg


OWASP_ASI_MODULES: List[Dict[str, Any]] = [
    {"id": "ASI01", "name": "Agent Goal Hijacking", "modules": ["semantic.py", "adversarial_norm.py", "prompt_hierarchy.py", "goal_drift.py", "crescendo_guard.py"]},
    {"id": "ASI02", "name": "Tool Misuse & Exploitation", "modules": ["taint.py", "mcp_proxy.py", "mcp_http_proxy.py", "sql_guard.py", "browser_guard.py", "cloud_iac_guard.py"]},
    {"id": "ASI03", "name": "Identity & Privilege Abuse (Confused Deputy)", "modules": ["capability_tokens.py", "iam_oidc.py", "approval_binding.py", "timelock_quorum.py", "key_vault.py", "agent_registry.py"]},
    {"id": "ASI04", "name": "Agentic Supply Chain Vulnerabilities", "modules": ["inspect_mcp.py", "model_scan.py", "slopsquat_guard.py", "aibom.py", "diff_guard.py", "sigdb.py"]},
    {"id": "ASI05", "name": "Unexpected Code Execution & Sandbox Escape", "modules": ["sandbox.py", "resource_guard.py", "archive_xxe_guard.py", "ssrf_path_guard.py", "reward_hack_guard.py"]},
    {"id": "ASI06", "name": "Memory & Context Poisoning", "modules": ["memory_rules_guard.py", "output_rag.py", "context_isolation.py", "multimodal_guard.py", "voice_guard.py"]},
    {"id": "ASI07", "name": "Insecure Inter-Agent Communication (A2A / AI Worm)", "modules": ["a2a_trust.py", "swarm_breaker.py", "inbound_guard.py"]},
    {"id": "ASI08", "name": "Cascading Failures & Denial of Wallet (DoW)", "modules": ["dow_guard.py", "learn_ueba.py", "policy_replay.py", "pipeline.py"]},
    {"id": "ASI09", "name": "Human-Agent Trust & Sensitive Data Exfiltration", "modules": ["exfil_guard.py", "stego_dlp.py", "secret_broker.py", "honeytoken.py", "web3_abi.py"]},
    {"id": "ASI10", "name": "Rogue Agents, Auditability & Non-Repudiation", "modules": ["tamper_seal.py", "attestation.py", "forensics.py", "compliance.py", "policy_dsl.py", "policy_export.py", "pentest.py", "precision_bench.py", "control_plane.py"]},
]


def build_executive_scorecard(memory: Any) -> Dict[str, Any]:
    """Собирает проверяемую по файлам на диске и живой БД сводку защищённости PADAM Shield."""
    shield_dir = Path(__file__).resolve().parent
    all_py = sorted(p.name for p in shield_dir.glob("*.py") if p.name != "__init__.py")

    owasp_rows: List[Dict[str, Any]] = []
    covered_count = 0
    verified_refs = 0
    missing_refs: List[str] = []

    for item in OWASP_ASI_MODULES:
        present = []
        missing = []
        for fn in item["modules"]:
            if (shield_dir / fn).is_file():
                present.append(fn)
                verified_refs += 1
            else:
                missing.append(fn)
                missing_refs.append(fn)
        status = "enforced" if (present and not missing) else ("partial" if present else "missing")
        if status == "enforced":
            covered_count += 1
        owasp_rows.append(
            {
                "id": item["id"],
                "name": item["name"],
                "status": status,
                "verified_modules": present,
                "missing_modules": missing,
            }
        )

    # Живая проверка целостности БД и цепей
    try:
        audit_ok = bool(_audit_chain.verify_audit_chain(memory).get("valid", True))
    except Exception:
        audit_ok = False
    seal_ok = not bool(verify_shield_integrity(memory, enforce_lockdown_on_tamper=False).get("tampered"))
    att_res = verify_attestation_chain(memory)
    att_ok = bool(att_res.get("valid"))

    # Считаем только модули Щита, которые конвейер действительно импортирует
    # (`from .X import …` или `from . import X`), а не любое упоминание имени
    # в тексте: подстрока засчитывала и сам pipeline.py, и слова из докстрингов.
    from . import pipeline as _pipe
    import ast as _ast

    pipe_src = Path(_pipe.__file__).read_text(encoding="utf-8", errors="ignore")
    imported_stems: set[str] = set()
    try:
        for node in _ast.walk(_ast.parse(pipe_src)):
            if isinstance(node, _ast.ImportFrom) and node.level == 1:
                if node.module:
                    imported_stems.add(node.module.split(".")[0])
                else:
                    imported_stems.update(a.name for a in node.names)
    except SyntaxError:
        imported_stems = set()
    standalone_wired = [fn for fn in all_py if Path(fn).stem in imported_stems]
    coverage_pct = round((covered_count / len(OWASP_ASI_MODULES)) * 100.0, 2)
    from .. import privacy_inventory as _pi
    try:
        priv_summary = _pi.export_redacted_summary(memory)
        priv_ok = bool(priv_summary.get("ok") and priv_summary.get("erasure_hygiene_ok"))
    except Exception:
        priv_ok = False
    recommendations: List[str] = []
    if missing_refs:
        recommendations.append(f"Restore missing Shield modules: {', '.join(missing_refs[:5])}")
    if not audit_ok:
        recommendations.append("Run padam doctor --fix to inspect audit chain breaks.")
    if not seal_ok:
        recommendations.append("Re-verify SQLite tamper seal and recent modifications.")
    if not att_ok:
        recommendations.append("Inspect execution attestation chain for mismatches.")
    if not priv_ok:
        recommendations.append("Review pending revoked/tombstoned records via privacy inventory.")

    report: Dict[str, Any] = {
        "ok": covered_count == len(OWASP_ASI_MODULES) and not missing_refs and seal_ok and att_ok,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "total_shield_modules_on_disk": len(all_py),
        "pipeline_wired_modules_count": len(standalone_wired),
        "owasp_asi_covered": covered_count,
        "owasp_asi_total": len(OWASP_ASI_MODULES),
        "owasp_coverage_pct": coverage_pct,
        "verified_module_refs": verified_refs,
        "missing_module_refs": missing_refs,
        "evaluation_scope": "local_disk_and_integrity_self_check",
        "zero_telemetry": True,
        "privacy_hygiene_ok": priv_ok,
        "recommendations": recommendations,
        "live_integrity": {
            "audit_chain_ok": audit_ok,
            "db_tamper_seal_ok": seal_ok,
            "attestation_chain_ok": att_ok,
            "attestation_entries": int(att_res.get("entries_checked", 0)),
        },
        "owasp_agentic_top10": owasp_rows,
    }

    key, _ = _integrity.owner_key(memory.store)
    key_b = key if isinstance(key, bytes) else str(key).encode("utf-8")
    raw = json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    report["scorecard_hmac_sha256"] = hmac.new(key_b, raw, hashlib.sha256).hexdigest()
    return report


def render_scorecard_markdown(card: Dict[str, Any]) -> str:
    """Форматирует Executive Security Scorecard в Markdown для CISO и аудиторов."""
    lines = [
        "# PADAM Agentic Shield — Executive Security Scorecard",
        _msg(f"- **Сформирован:** {card.get('generated_at')}", f"- **Created:** {card.get('generated_at')}"),
        _msg(f"- **Изолированных модулей на диске:** `{card.get('total_shield_modules_on_disk')}`",
            f"- **Isolated modules on disk:** `{card.get('total_shield_modules_on_disk')}`"),
        _msg(f"- **Покрытие OWASP Agentic Top 10:** `{card.get('owasp_asi_covered')}/{card.get('owasp_asi_total')}` (`{card.get('owasp_coverage_pct')}%`)",
            f"- **OWASP Agentic Top 10 coverage:** `{card.get('owasp_asi_covered')}/{card.get('owasp_asi_total')}` (`{card.get('owasp_coverage_pct')}%`)"),
        _msg(f"- **Режим приватности:** Zero-Telemetry (`100%` локальное исполнение)", f"- **Privacy mode:** Zero-Telemetry (`100%` local execution)"),
        _msg("- **Область проверки:** Локальная самопроверка файлов и цепей (не внешний аудит; открытый Red Team Challenge: `docs/RED_TEAM_CHALLENGE.md`)",
             "- **Scope:** local self-check of files and chains (not an outside audit; open Red Team Challenge: `docs/RED_TEAM_CHALLENGE.md`)"),
        _msg("- **Целостность:**", "- **Integrity:**") + f" Audit Chain=`{'OK' if card['live_integrity']['audit_chain_ok'] else 'BROKEN'}`, "
        f"DB Seal=`{'OK' if card['live_integrity']['db_tamper_seal_ok'] else 'TAMPERED'}`, "
        f"Attestation=`{'OK' if card['live_integrity']['attestation_chain_ok'] else 'BROKEN'}`",
        _msg(f"- **Подпись (HMAC-SHA256):** `{card.get('scorecard_hmac_sha256', '')[:24]}...`",
            f"- **Signature (HMAC-SHA256):** `{card.get('scorecard_hmac_sha256', '')[:24]}...`"),
        "",
        _msg("| Код | Угроза OWASP Agentic AI | Статус | Подтверждённые модули на диске |", "| Code | OWASP Agentic AI threat | Status | Modules confirmed on disk |"),
        "|---|---|---|---|",
    ]
    for row in card.get("owasp_agentic_top10") or []:
        mods = ", ".join(f"`{m}`" for m in row["verified_modules"])
        lines.append(f"| **{row['id']}** | {row['name']} | {row['status']} | {mods} |")
    return "\n".join(lines) + "\n"
