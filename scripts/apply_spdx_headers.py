# SPDX-License-Identifier: LicenseRef-PADAM-1.1
# -*- coding: utf-8 -*-
"""Идемпотентная проставка и проверка заголовков SPDX-License-Identifier во всех исходниках репозитория."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SKIP_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "build",
    "dist",
    "target",
    ".venv",
    "venv",
    "docs",
    "examples",
    "redteam",
}

TARGET_DIRS = (
    "padam",
    "scripts",
    "extensions",
    "packages",
    ".github",
    "android/app/src",
    "desktop/src-tauri/src",
)

EXT_PREFIX = {
    ".py": "#",
    ".js": "//",
    ".mjs": "//",
    ".cjs": "//",
    ".ts": "//",
    ".tsx": "//",
    ".kt": "//",
    ".rs": "//",
}

APACHE_PREFIXES = (
    ".github/actions/padam-agentic-shield/",
    "packages/padam-shield-js/",
)


def expected_spdx_for(rel_posix: str) -> str:
    """Возвращает канонический идентификатор SPDX для файла по границам двойного лицензирования."""
    for pref in APACHE_PREFIXES:
        if rel_posix.startswith(pref):
            return "Apache-2.0"
    return "LicenseRef-PADAM-1.1"


def iter_source_files(root: Path = ROOT) -> list[Path]:
    """Собирает исходные файлы кода в целевых каталогах репозитория."""
    out: list[Path] = []
    for rel_dir in TARGET_DIRS:
        base = root / rel_dir
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            if any(part in SKIP_DIRS for part in p.relative_to(root).parts):
                continue
            if p.suffix.lower() in EXT_PREFIX:
                out.append(p)
    return out


def insert_spdx_line(text: str, *, ext: str, spdx_id: str) -> tuple[str, bool]:
    """Добавляет или нормализует строку SPDX-License-Identifier в верхней части файла."""
    comment = EXT_PREFIX[ext]
    target_line = f"{comment} SPDX-License-Identifier: {spdx_id}"
    lines = text.splitlines(keepends=True)

    # Проверяем первые 6 строк на наличие любого SPDX-License-Identifier
    for idx, ln in enumerate(lines[:6]):
        if "SPDX-License-Identifier:" in ln:
            if target_line in ln:
                return text, False
            newline = "\r\n" if ln.endswith("\r\n") else ("\n" if ln.endswith("\n") else "")
            lines[idx] = target_line + newline
            return "".join(lines), True

    # Определяем позицию вставки после shebang / coding / 'use strict'
    insert_at = 0
    if lines and lines[0].startswith("#!"):
        insert_at = 1
    if insert_at < len(lines) and ext == ".py" and "coding" in lines[insert_at] and lines[insert_at].lstrip().startswith("#"):
        insert_at += 1
    if insert_at == 0 and lines and lines[0].strip() in ("'use strict';", '"use strict";'):
        insert_at = 1

    eol = "\r\n" if (lines and lines[0].endswith("\r\n")) else "\n"
    new_lines = lines[:insert_at] + [target_line + eol] + lines[insert_at:]
    return "".join(new_lines), True


def process_repo(root: Path = ROOT, *, write: bool = False) -> dict:
    """Проверяет или расставляет SPDX-заголовки по всему репозиторию."""
    files = iter_source_files(root)
    missing_or_mismatch: list[dict[str, str]] = []
    updated: list[str] = []

    for fp in files:
        rel = fp.relative_to(root).as_posix()
        exp = expected_spdx_for(rel)
        raw = fp.read_text(encoding="utf-8")
        new_txt, changed = insert_spdx_line(raw, ext=fp.suffix.lower(), spdx_id=exp)
        if changed:
            missing_or_mismatch.append({"file": rel, "expected": exp})
            if write:
                fp.write_text(new_txt, encoding="utf-8")
                updated.append(rel)

    return {
        "ok": True if write else (len(missing_or_mismatch) == 0),
        "files_checked": len(files),
        "needed_updates": len(missing_or_mismatch),
        "updated": updated,
        "pending": [] if write else missing_or_mismatch,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Apply or check SPDX-License-Identifier headers.")
    parser.add_argument("--write", action="store_true", help="Вставить отсутствующие заголовки SPDX")
    parser.add_argument("--check", action="store_true", help="Проверить без записи (код 1 при пропусках)")
    parser.add_argument("--json", action="store_true", help="Вывод в JSON")
    args = parser.parse_args(argv)

    rep = process_repo(ROOT, write=bool(args.write))
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print(f"SPDX check: {rep['files_checked']} files, needed_updates={rep['needed_updates']}, updated={len(rep['updated'])}")
    if args.check and not rep["ok"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
