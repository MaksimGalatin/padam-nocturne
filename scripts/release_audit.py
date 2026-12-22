# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""Предрелизный аудит целостности PADAM Nocturne (v0.9.3+).

Проверяет без изменения репозитория:
1. Согласованность версий во всех ключевых манифестах и пакетах;
2. Наличие раздела текущей версии в CHANGELOG.md;
3. Валидность списка инструментов MCP tools/list (9 базовых по умолчанию, нет дублей имён);
4. Паритет таблицы docs/PARITY_STUDIO_MCP.md (0 непроверенных строк);
5. Целостность браузерного моста extensions/browser-padam и архивов extensions/dist/*.zip.
"""
from __future__ import annotations

import json
import re
import sys
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def _read_version_markers(root: Path = ROOT) -> dict[str, str]:
    markers: dict[str, str] = {}
    py_init = (root / "padam" / "__init__.py").read_text(encoding="utf-8")
    m_init = re.search(r'__version__\s*=\s*"([^"]+)"', py_init)
    markers["padam/__init__.py"] = m_init.group(1) if m_init else ""

    pyproj = (root / "pyproject.toml").read_text(encoding="utf-8")
    m_pp = re.search(r'^version\s*=\s*"([^"]+)"', pyproj, re.MULTILINE)
    markers["pyproject.toml"] = m_pp.group(1) if m_pp else ""

    gradle = (root / "android" / "app" / "build.gradle.kts").read_text(encoding="utf-8")
    m_gr = re.search(r'versionName\s*=\s*"([^"]+)"', gradle)
    markers["android/app/build.gradle.kts"] = m_gr.group(1) if m_gr else ""

    cargo = (root / "desktop" / "tauri" / "Cargo.toml").read_text(encoding="utf-8")
    m_cg = re.search(r'^version\s*=\s*"([^"]+)"', cargo, re.MULTILINE)
    markers["desktop/tauri/Cargo.toml"] = m_cg.group(1) if m_cg else ""

    for rel in (
        "desktop/tauri/tauri.conf.json",
        "extensions/chromium/manifest.json",
        "extensions/firefox/manifest.json",
        "extensions/vscode-padam/package.json",
        "packages/npm-padam-mcp/package.json",
        "packages/padam-client/package.json",
        "packages/padam-client/jsr.json",
        # 10.12.2026: плагины Claude Code, Cursor и Gemini CLI стояли на 0.9.2 при пакете 0.9.3 — проверка их не видела.
        ".claude-plugin/plugin.json",
        "plugins/cursor/.cursor-plugin/plugin.json",
        "plugins/gemini-cli/gemini-extension.json",
    ):
        p = root / rel
        if p.exists():
            markers[rel] = str(json.loads(p.read_text(encoding="utf-8")).get("version") or "")

    mkt = root / ".claude-plugin" / "marketplace.json"
    if mkt.exists():
        for i, pl in enumerate(json.loads(mkt.read_text(encoding="utf-8")).get("plugins") or []):
            markers[f".claude-plugin/marketplace.json:plugins[{i}]"] = str(pl.get("version") or "")
    lock = root / "desktop" / "tauri" / "Cargo.lock"
    if lock.exists():
        m_lk = re.search(r'name = "padam-studio-desktop"\r?\nversion = "([^"]+)"', lock.read_text(encoding="utf-8"))
        markers["desktop/tauri/Cargo.lock"] = m_lk.group(1) if m_lk else ""
    cff = root / "CITATION.cff"
    if cff.exists():
        m_cf = re.search(r'(?m)^version:\s*"([^"]+)"', cff.read_text(encoding="utf-8"))
        markers["CITATION.cff"] = m_cf.group(1) if m_cf else ""

    srv = root / "server.json"
    if srv.exists():
        data = json.loads(srv.read_text(encoding="utf-8"))
        markers["server.json"] = str(data.get("version") or "")
        pkgs = data.get("packages") or []
        if pkgs:
            markers["server.json:packages[0]"] = str(pkgs[0].get("version") or "")
    return markers


def run_release_audit(root: Path = ROOT, *, require_dist_zips: bool = True) -> dict[str, Any]:
    errors: list[str] = []
    markers = _read_version_markers(root)
    canonical = markers.get("padam/__init__.py", "")
    if not canonical:
        errors.append("missing canonical __version__ in padam/__init__.py")
    for k, v in markers.items():
        if v != canonical:
            errors.append(f"version mismatch in {k}: {v!r} != {canonical!r}")

    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    if canonical and f"## {canonical}" not in changelog and f"[{canonical}]" not in changelog and f"v{canonical}" not in changelog:
        errors.append(f"CHANGELOG.md missing section for {canonical}")

    # Проверка базового набора MCP-инструментов
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    from padam import mcp_server

    default_tools = [t["name"] for t in mcp_server.TOOLS]
    if len(default_tools) != 9 or len(set(default_tools)) != 9:
        errors.append(f"default TOOLS count/uniqueness invalid: {len(default_tools)}")

    # Паритет Studio <-> MCP
    parity_doc = root / "docs" / "PARITY_STUDIO_MCP.md"
    if not parity_doc.exists():
        errors.append("missing docs/PARITY_STUDIO_MCP.md")
    else:
        txt = parity_doc.read_text(encoding="utf-8")
        if "НЕТ:" in txt:
            errors.append("docs/PARITY_STUDIO_MCP.md contains 'НЕТ:' uncovered Studio/API entries")
        m_tot = re.search(r"Всего пар `\(инструмент, action\)`:\s*\*\*(\d+)\*\*", txt)
        tot = m_tot.group(1) if m_tot else ""
        for label in ("Есть в MCP", "Есть в Studio", "Есть в API", "Покрыто автотестами"):
            if not tot or f"**{tot} из {tot}**" not in txt or label not in txt:
                errors.append(f"parity summary missing {tot}/{tot} for {label}")
        if tot and f"Покрыто автотестами: **{tot} из {tot}**" not in txt:
            errors.append(f"parity test coverage is below {tot}/{tot}")

    # Проверка браузерного моста
    ext_bp = root / "extensions" / "browser-padam"
    for req_f in ("manifest.json", "background.js", "popup.html", "popup.js", "content_gemini.js"):
        if not (ext_bp / req_f).exists():
            errors.append(f"missing extensions/browser-padam/{req_f}")

    # Проверка дистрибутивных zip-архивов расширений (Chromium & Firefox)
    if require_dist_zips:
        for flavor in ("chromium", "firefox"):
            zp = root / "extensions" / "dist" / f"padam-memory-guard-{flavor}.zip"
            if not zp.exists():
                errors.append(f"missing {zp.relative_to(root)}")
                continue
            with zipfile.ZipFile(zp, "r") as zf:
                names = set(zf.namelist())
                if "manifest.json" not in names or "LICENSE" not in names:
                    errors.append(f"{zp.name} missing manifest.json or LICENSE")
                else:
                    # 10.12.2026: в архивах лежала Лицензия 1.1 при корневой 1.2 — проверялось только наличие файла.
                    lic_zip = zf.read("LICENSE").replace(b"\r\n", b"\n")
                    lic_root = (root / "LICENSE").read_bytes().replace(b"\r\n", b"\n")
                    # 10.12.2026 (Нова, п.5): в архиве могли остаться свежие LICENSE и версия вместе со старым кодом.
                    # Каждый файл исходной папки расширения обязан лежать в архиве байт в байт, лишних файлов нет.
                    src_dir = root / "extensions" / flavor
                    # Текстовые файлы сравниваются без учёта концов строк (CRLF в рабочей копии Windows, LF в CI).
                    src_files = {p.relative_to(src_dir).as_posix(): p.read_bytes().replace(b"\r\n", b"\n")
                                 for p in sorted(src_dir.rglob("*")) if p.is_file() and p.name != "README.md"}  # как в pack_browser_extensions.py
                    for rel_name, data in src_files.items():
                        if rel_name not in names:
                            errors.append(f"{zp.name}: {rel_name} is missing from the archive")
                        elif zf.read(rel_name).replace(b"\r\n", b"\n") != data:
                            errors.append(f"{zp.name}: {rel_name} differs from extensions/{flavor}/{rel_name}")
                    for extra in sorted(names - set(src_files) - {"LICENSE"}):
                        if not extra.endswith("/"):
                            errors.append(f"{zp.name}: {extra} is not in extensions/{flavor}")
                    if lic_zip != lic_root:
                        head = lic_zip.split(b"\n", 1)[0].decode("utf-8", "replace")
                        errors.append(f"{zp.name}: LICENSE inside differs from the root LICENSE ({head!r}); run scripts/pack_browser_extensions.py")
                    mver = json.loads(zf.read("manifest.json").decode("utf-8")).get("version")
                    if canonical and mver != canonical:
                        errors.append(f"{zp.name} manifest version {mver!r} != {canonical!r}")

    # Проверка лицензионных документов, границ Apache-2.0/PADAM-1.2 и 100% SPDX
    scripts_dir = str((root / "scripts").resolve())
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    from license_audit import run_license_audit  # type: ignore[import-not-found]

    lic_rep = run_license_audit(root, strict_spdx=True)
    if not lic_rep["ok"]:
        errors.extend(f"license_audit:{e}" for e in lic_rep["errors"])

    return {
        "ok": len(errors) == 0,
        "version": canonical,
        "markers_checked": len(markers),
        "default_mcp_tools": len(default_tools),
        "license_audit_ok": lic_rep["ok"],
        "errors": errors,
    }


def main() -> int:
    rep = run_release_audit()
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
