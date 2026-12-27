# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Поднять номер версии PADAM во всех манифестах одной командой (10.12.2026).

Зачем: перед 0.9.4 проверка нашла, что манифесты плагинов Claude Code, Cursor и Gemini CLI застряли на 0.9.2, а
CITATION.cff писал Лицензию 1.1 — номер версии правили руками по памяти, и часть мест выпадала. Скрипт знает
все места сам и по умолчанию только показывает, что изменит.

    python scripts/bump_version.py 0.9.4            # показать, что изменится (ничего не пишет)
    python scripts/bump_version.py 0.9.4 --write    # записать
    python scripts/bump_version.py 0.9.4 --write --date 2026-12-11   # дата выпуска: CITATION.cff и заголовок CHANGELOG

После записи: python scripts/pack_browser_extensions.py (архивы расширений с новой версией и LICENSE),
затем python scripts/release_audit.py — он проверяет все эти места.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# (файл, вид): json — поле "version" верхнего уровня; regex — (шаблон, замена с {v}).
JSON_FILES = (
    "desktop/tauri/tauri.conf.json",
    "extensions/chromium/manifest.json",
    "extensions/firefox/manifest.json",
    "extensions/vscode-padam/package.json",
    "packages/npm-padam-mcp/package.json",
    "packages/padam-client/package.json",
    "packages/padam-client/jsr.json",
    ".claude-plugin/plugin.json",
    "plugins/cursor/.cursor-plugin/plugin.json",
    "plugins/gemini-cli/gemini-extension.json",
)
REGEX_FILES = (
    ("padam/__init__.py", r'(__version__\s*=\s*")[^"]+(")'),
    ("pyproject.toml", r'(?m)(^version\s*=\s*")[^"]+(")'),
    ("android/app/build.gradle.kts", r'(versionName\s*=\s*")[^"]+(")'),
    ("desktop/tauri/Cargo.toml", r'(?m)(^version\s*=\s*")[^"]+(")'),
    ("desktop/tauri/Cargo.lock", r'(name = "padam-studio-desktop"\nversion = ")[^"]+(")'),
    ("CITATION.cff", r'(?m)(^version:\s*")[^"]+(")'),
    ("CITATION.cff", r'(license-url:\s*"https://github\.com/MaksimGalatin/padam-nocturne/blob/)[^/"]+(/LICENSE")'),
)

# 26.12.2026: места, которые скрипт пропускал. README показывал картинку «v0.6.5», сайт документации — 0.8.0, чарт
# Helm — 0.9.1, iOS — 0.9.2, а номер в манифестах был верный. Здесь меняются ВСЕ совпадения шаблона в файле.
# Анимации GIF, снимки Studio и слайды docs/assets/slides скрипт не рисует: их переснимают перед выпуском.
EVERY_FILES = (
    ("deploy/helm/padam-shield/Chart.yaml", r'(?m)(^(?:version:\s*|appVersion:\s*"))[0-9][^"\s]*("?)'),
    ("deploy/helm/padam-shield/values.yaml", r'(?m)(^\s*tag:\s*")[^"]+(")'),
    ("deploy/helm/padam-shield/templates/deployment-sidecar.yaml",
     r'((?:app\.kubernetes\.io/version:\s*"|image:\s*docker\.io/codeeternal/padam-nocturne:))[0-9][0-9a-z.]*("?)'),
    ("ios/PADAMStudio/project.yml", r'(MARKETING_VERSION:\s*")[^"]+(")'),
    ("ios/PADAMStudio/Info.plist", r'(<key>CFBundleShortVersionString</key>\s*<string>)[^<]+(</string>)'),
    ("docs/site_locales.py", r'(NOCTURNE |(?:Версия|Version|Versión|版本) |"name":"padam","version":")[0-9]+\.[0-9]+\.[0-9]+()'),
    ("docs/assets/banner.svg", r'(>v)[0-9]+\.[0-9]+\.[0-9]+()'),
    ("docs/assets/demo-quarantine.svg", r'((?:NOCTURNE|padam-nocturne|Measured on) )[0-9]+\.[0-9]+\.[0-9]+()'),
    (".github/actions/padam-agentic-shield/action.yml", r'(padam-nocturne>=)[0-9]+\.[0-9]+\.[0-9]+()'),
)


# 11.12.2026: versionCode Android. Скрипт поднимал versionName, а versionCode остался 15 и у 0.9.3, и у 0.9.4 —
# Android сравнивает именно versionCode, и при следующем выпуске с тем же числом обновление поверх могло бы не встать.
# Правило: versionName меняется — versionCode растёт на 1; тот же versionName — versionCode не трогаем (повторный запуск).
_GRADLE = "android/app/build.gradle.kts"
_VCODE = re.compile(r"(versionCode\s*=\s*)(\d+)")
_VNAME = re.compile(r'versionName\s*=\s*"([^"]+)"')


def _version_code_step(new: str, root: Path) -> tuple[int, int] | None:
    """(было, станет) для versionCode или None, если поднимать не нужно."""
    p = root / _GRADLE
    if not p.exists():
        return None
    t = _read(p)[0]
    mc, mn = _VCODE.search(t), _VNAME.search(t)
    if not mc or not mn or mn.group(1) == new:
        return None
    return int(mc.group(2)), int(mc.group(2)) + 1


def _read(p: Path) -> tuple[str, bool]:
    raw = p.read_bytes()
    return raw.decode("utf-8").replace("\r\n", "\n"), b"\r\n" in raw


def _write(p: Path, text: str, crlf: bool) -> None:
    p.write_bytes((text.replace("\n", "\r\n") if crlf else text).encode("utf-8"))


def plan(new: str, date: str, root: Path = ROOT) -> list[tuple[str, str, str, str]]:
    """Список (файл, что, было, станет) без записи на диск."""
    out: list[tuple[str, str, str, str]] = []
    for rel in JSON_FILES:
        p = root / rel
        if not p.exists():
            continue
        t, _ = _read(p)
        m = re.search(r'"version"\s*:\s*"([^"]+)"', t)
        if m:
            out.append((rel, "version", m.group(1), new))
    for rel, pat in REGEX_FILES:
        p = root / rel
        if not p.exists():
            continue
        t, _ = _read(p)
        m = re.search(pat, t)
        if m:
            было = t[m.end(1):m.start(2)]
            станет = f"v{new}" if "license-url" in pat else new
            out.append((rel, "license-url" if "license-url" in pat else "version", было, станет))
    for rel, pat in EVERY_FILES:
        p = root / rel
        if p.exists():
            t, _ = _read(p)
            for m in re.finditer(pat, t):
                out.append((rel, "version", t[m.end(1):m.start(2)], new))
    шаг = _version_code_step(new, root)
    if шаг:
        out.append((_GRADLE, "versionCode", str(шаг[0]), str(шаг[1])))
    p = root / "server.json"
    if p.exists():
        d = json.loads(_read(p)[0])
        out.append(("server.json", "version", str(d.get("version")), new))
        for i, pk in enumerate(d.get("packages") or []):
            out.append(("server.json", f"packages[{i}].version", str(pk.get("version")), new))
    p = root / ".claude-plugin" / "marketplace.json"
    if p.exists():
        d = json.loads(_read(p)[0])
        for i, pl in enumerate(d.get("plugins") or []):
            out.append((".claude-plugin/marketplace.json", f"plugins[{i}].version", str(pl.get("version")), new))
    p = root / "CITATION.cff"
    if p.exists():
        m = re.search(r'(?m)^date-released:\s*"([^"]+)"', _read(p)[0])
        if m:
            out.append(("CITATION.cff", "date-released", m.group(1), date))
    head = _changelog_head(new, date, root)
    if head:
        out.append(("CHANGELOG.md", "heading", head[0][3:], head[1][3:]))
    return out


# 10.12.2026: заголовок раздела выпуска в CHANGELOG. Скрипт поднимал номер в 20 местах, а заголовок
# «## Unreleased (0.9.4) — … (draft, pending the owner's approval)» оставался бы в выпуске на PyPI и в GitHub Release.
# Меняется только раздел той же версии, что выпускается; пометка «draft…» снимается, дата пишется как у прежних
# выпусков («## 0.9.3 — 7 December 2026»). Месяцы списком: strftime('%B') зависит от локали системы.
_CHANGELOG_HEAD = re.compile(r"(?m)^## Unreleased \(([^)]+)\)([^\n]*)$")
_MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
           "November", "December")


def _changelog_unreleased(root: Path = ROOT) -> str | None:
    """Версия в заголовке «## Unreleased (X)», если он есть."""
    p = root / "CHANGELOG.md"
    if not p.exists():
        return None
    m = _CHANGELOG_HEAD.search(_read(p)[0])
    return m.group(1).strip() if m else None


def _changelog_head(new: str, date: str, root: Path = ROOT) -> tuple[str, str] | None:
    """(строка заголовка сейчас, строка после выпуска) — только для раздела выпускаемой версии."""
    p = root / "CHANGELOG.md"
    if not p.exists():
        return None
    m = _CHANGELOG_HEAD.search(_read(p)[0])
    if not m or m.group(1).strip() != new:
        return None
    d = _dt.date.fromisoformat(date)
    хвост = re.sub(r"\s*\((?:draft|черновик)[^)]*\)", "", m.group(2)).rstrip()
    return m.group(0), f"## {new} — {d.day} {_MONTHS[d.month - 1]} {d.year}{хвост}"


def problems(root: Path = ROOT) -> list[str]:
    """10.12.2026 (Нова, п.6): каждое место обязано найтись ровно один раз, иначе не пишем ничего.

    Переименованный манифест или изменённый формат иначе оставили бы рабочую копию с частично поднятой версией.
    """
    out: list[str] = []
    for rel in JSON_FILES:
        p = root / rel
        if not p.exists():
            out.append(f"{rel}: file not found")
            continue
        k = len(re.findall(r'"version"\s*:\s*"[^"]+"', _read(p)[0]))
        if k < 1:
            out.append(f"{rel}: no \"version\" field")
    for rel, pat in REGEX_FILES:
        p = root / rel
        if not p.exists():
            out.append(f"{rel}: file not found")
            continue
        k = len(re.findall(pat, _read(p)[0]))
        if k != 1:
            out.append(f"{rel}: pattern {pat!r} matched {k} times (expected 1)")
    g = root / _GRADLE
    if g.exists() and len(_VCODE.findall(_read(g)[0])) != 1:
        out.append(f"{_GRADLE}: versionCode matched not exactly once")
    for rel in ("server.json", ".claude-plugin/marketplace.json", "CITATION.cff"):
        if not (root / rel).exists():
            out.append(f"{rel}: file not found")
    p = root / "CITATION.cff"
    if p.exists() and len(re.findall(r'(?m)^date-released:\s*"[^"]+"', _read(p)[0])) != 1:
        out.append("CITATION.cff: date-released matched not exactly once")
    return out


def apply(new: str, date: str, root: Path = ROOT) -> int:
    беды = problems(root)
    if беды:
        raise SystemExit("bump_version: nothing written, the plan is incomplete:\n  " + "\n  ".join(беды))
    n = 0
    шаг = _version_code_step(new, root)
    if шаг:
        g = root / _GRADLE
        t, crlf = _read(g)
        _write(g, _VCODE.sub(lambda m: m.group(1) + str(шаг[1]), t, count=1), crlf)
        n += 1
    for rel in JSON_FILES:
        p = root / rel
        if not p.exists():
            continue
        t, crlf = _read(p)
        t2, k = re.subn(r'("version"\s*:\s*")[^"]+(")', lambda m: m.group(1) + new + m.group(2), t, count=1)
        if k:
            _write(p, t2, crlf)
            n += 1
    for rel, pat in REGEX_FILES:
        p = root / rel
        if not p.exists():
            continue
        t, crlf = _read(p)
        значение = f"v{new}" if "license-url" in pat else new
        t2, k = re.subn(pat, lambda m: m.group(1) + значение + m.group(2), t, count=1)
        if k:
            _write(p, t2, crlf)
            n += 1
    for rel, pat in EVERY_FILES:
        p = root / rel
        if not p.exists():
            continue
        t, crlf = _read(p)
        t2, k = re.subn(pat, lambda m: m.group(1) + new + m.group(2), t)
        if k:
            _write(p, t2, crlf)
            n += k
    for rel, keys in (("server.json", ("packages",)), (".claude-plugin/marketplace.json", ("plugins",))):
        p = root / rel
        if not p.exists():
            continue
        t, crlf = _read(p)
        if rel == "server.json":
            # Поля version в server.json: верхнее и у каждого пакета — все они номер выпуска.
            t2, k = re.subn(r'("version"\s*:\s*")[0-9][^"]*(")', lambda m: m.group(1) + new + m.group(2), t)
        else:
            t2, k = re.subn(r'("version"\s*:\s*")[0-9][^"]*(")', lambda m: m.group(1) + new + m.group(2), t)
        if k:
            _write(p, t2, crlf)
            n += k
    p = root / "CITATION.cff"
    if p.exists():
        t, crlf = _read(p)
        t2, k = re.subn(r'(?m)(^date-released:\s*")[^"]+(")', lambda m: m.group(1) + date + m.group(2), t, count=1)
        if k:
            _write(p, t2, crlf)
    head = _changelog_head(new, date, root)
    if head:
        p = root / "CHANGELOG.md"
        t, crlf = _read(p)
        _write(p, t.replace(head[0], head[1], 1), crlf)
        n += 1
    return n


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Bump the PADAM version in every manifest (dry run by default).")
    ap.add_argument("version", help="new version, e.g. 0.9.4")
    ap.add_argument("--write", action="store_true", help="write the changes (default: only show them)")
    ap.add_argument("--date", default=_dt.date.today().isoformat(), help="release date for CITATION.cff (YYYY-MM-DD)")
    a = ap.parse_args(argv)
    if not re.fullmatch(r"\d+\.\d+\.\d+([.-]?(a|b|rc|dev)\d+)?", a.version):
        print(f"not a version: {a.version}", file=sys.stderr)
        return 2
    try:
        _dt.date.fromisoformat(a.date)
    except ValueError:
        print(f"not a date (YYYY-MM-DD): {a.date}", file=sys.stderr)
        return 2
    rows = plan(a.version, a.date)
    for rel, what, было, станет in rows:
        mark = "=" if было == станет else "->"
        print(f"{rel:48} {what:22} {было} {mark} {станет}")
    беды = problems()
    if беды:
        print("\nthe plan is incomplete, nothing will be written:\n  " + "\n  ".join(беды), file=sys.stderr)
        return 3
    черновик = _changelog_unreleased()
    if черновик and черновик != a.version:
        print(f"\nnote: CHANGELOG.md has 'Unreleased ({черновик})', not {a.version}; its heading is left as is.")
    if not a.write:
        print(f"\n{len(rows)} places; dry run, nothing written (add --write).")
        return 0
    n = apply(a.version, a.date)
    print(f"\nwritten: {n} replacements. Next: python scripts/pack_browser_extensions.py && python scripts/release_audit.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
