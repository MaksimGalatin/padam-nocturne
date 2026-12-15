# SPDX-License-Identifier: LicenseRef-PADAM-1.2
# -*- coding: utf-8 -*-
"""Автоматический аудит лицензионной и IP-чистоты репозитория PADAM NOCTURNE (`scripts/license_audit.py`)."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from apply_spdx_headers import expected_spdx_for, iter_source_files  # noqa: E402

REQUIRED_LEGAL_FILES: dict[str, list[str]] = {
    "LICENSE": ["PADAM LICENSE 1.2", "Apache-2.0", "Maksim", "CODE Eternal LLC"],
    "CONTRIBUTING.md": ["Signed-off-by", "CLA.md"],
    "CLA.md": ["CODE Eternal LLC", "0008138873", "DCO"],
    "COMMERCIAL-LICENSE.md": ["PADAM License 1.2", "Apache-2.0", "0008138873"],
    "COMMERCIAL_LICENSE_TERMS.md": ["LicenseRef-PADAM-1.2", "Apache-2.0", "0008138873"],
    "EULA_AND_COMMERCIAL_TERMS.txt": ["PADAM LICENSE 1.2"],
    "TRADEMARKS.md": ["Maksim", "CODE Eternal"],
    ".github/actions/padam-agentic-shield/LICENSE": ["Apache License", "2.0"],
    "packages/padam-shield-js/LICENSE": ["Apache License", "2.0"],
    "sdks/LICENSE": ["Apache License", "2.0"],
}

FORBIDDEN_SPDX = ("GPL-2.0", "GPL-3.0", "LGPL-", "AGPL-3.0", "WTFPL")
SPDX_RE = re.compile(r"SPDX-License-Identifier:\s*([A-Za-z0-9.\-]+)")


THIN_ADAPTER_DIRS = (
    ".github/actions/padam-agentic-shield",
    "packages/padam-shield-js",
    "sdks",
)
MODEL_SUFFIXES = {".onnx", ".gguf", ".pkl", ".pt", ".safetensors"}


def check_thin_adapter_boundaries(root: Path) -> list[str]:
    """Гарантирует, что файлы ядра padam/shield/* и веса моделей не скопированы в Apache-2.0 адаптеры."""
    shield_dir = root / "padam" / "shield"
    core_names = (
        {p.name for p in shield_dir.glob("*.py") if p.name != "__init__.py"}
        if shield_dir.exists()
        else set()
    )
    violations: list[str] = []
    for rel_dir in THIN_ADAPTER_DIRS:
        ad_dir = root / rel_dir
        if not ad_dir.exists():
            continue
        for fp in sorted(ad_dir.rglob("*")):
            if not fp.is_file():
                continue
            rel = fp.relative_to(root).as_posix()
            if fp.name in core_names:
                violations.append(f"thin_adapter_boundary_breach: {rel} duplicates Core Engine module {fp.name}")
            if fp.suffix.lower() in MODEL_SUFFIXES:
                violations.append(f"thin_adapter_model_artifact: {rel}")
    return violations


def run_license_audit(root: Path = ROOT, *, strict_spdx: bool = True) -> dict:
    """Проверяет обязательные лицензионные документы, границы Apache-2.0/PADAM-1.2 и SPDX заголовки."""
    errors: list[str] = []
    warnings: list[str] = []

    checked_docs: list[str] = []
    for rel, needles in REQUIRED_LEGAL_FILES.items():
        fp = root / rel
        if not fp.exists():
            errors.append(f"missing_legal_file: {rel}")
            continue
        text = fp.read_text(encoding="utf-8", errors="replace")
        if len(text.strip()) < 40:
            errors.append(f"empty_legal_file: {rel}")
            continue
        for needle in needles:
            if needle.lower() not in text.lower():
                errors.append(f"missing_clause '{needle}' in {rel}")
        checked_docs.append(rel)

    files = iter_source_files(root)
    spdx_counts: dict[str, int] = {}
    missing_spdx: list[str] = []
    wrong_spdx: list[dict[str, str]] = []
    forbidden_hits: list[str] = []

    for fp in files:
        rel = fp.relative_to(root).as_posix()
        exp = expected_spdx_for(rel)
        head = "\n".join(fp.read_text(encoding="utf-8", errors="replace").splitlines()[:8])
        m = SPDX_RE.search(head)
        if not m:
            missing_spdx.append(rel)
            continue
        found = m.group(1)
        spdx_counts[found] = spdx_counts.get(found, 0) + 1
        if any(found.upper().startswith(bad) for bad in FORBIDDEN_SPDX):
            forbidden_hits.append(f"{rel}: {found}")
        if found != exp:
            wrong_spdx.append({"file": rel, "expected": exp, "found": found})

    boundary_violations = check_thin_adapter_boundaries(root)
    errors.extend(boundary_violations)

    if forbidden_hits:
        errors.append(f"forbidden_copyleft_spdx: {forbidden_hits}")
    if wrong_spdx:
        errors.append(f"spdx_boundary_mismatch: {wrong_spdx[:10]}")
    if missing_spdx:
        msg = f"missing_spdx_headers ({len(missing_spdx)}): {missing_spdx[:10]}"
        if strict_spdx:
            errors.append(msg)
        else:
            warnings.append(msg)

    return {
        "ok": len(errors) == 0,
        "legal_docs_checked": len(checked_docs),
        "source_files_scanned": len(files),
        "spdx_counts": spdx_counts,
        "missing_spdx_count": len(missing_spdx),
        "wrong_spdx_count": len(wrong_spdx),
        "boundary_violations_count": len(boundary_violations),
        "errors": errors,
        "warnings": warnings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify repository licensing and SPDX boundary hygiene.")
    parser.add_argument("--strict", action="store_true", help="Требовать SPDX-заголовок на всех 100 процентах целевых файлов")
    parser.add_argument("--json", action="store_true", help="Вывод в JSON")
    args = parser.parse_args(argv)

    rep = run_license_audit(ROOT, strict_spdx=bool(args.strict))
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print(f"License Audit: ok={rep['ok']} | docs={rep['legal_docs_checked']} | sources={rep['source_files_scanned']} | missing_spdx={rep['missing_spdx_count']} | errors={len(rep['errors'])}")
        for e in rep["errors"]:
            print("  ERROR:", e)
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
