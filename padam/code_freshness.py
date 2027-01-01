# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""19.11.2026: «установлено обновление — перезапустите».

Окно PADAM Studio у владельца держало в памяти код, запущенный вечером 18.11, хотя файлы на диске были уже
новые: выкатка обновляла файлы, а работающий процесс их не перечитывал, и владелец видел старую страницу.
Здесь запоминается отпечаток кода при запуске и сравнивается с файлами на диске: разошлись — страница просит
перезапустить приложение, а не молча показывает старое."""
from __future__ import annotations

import hashlib
import os
import time
from pathlib import Path
from typing import Any

_ПАПКА = Path(__file__).resolve().parent


def _iter_package_py():
    for f in sorted(_ПАПКА.rglob("*.py")):
        if "__pycache__" in f.parts or any(part.startswith(".") for part in f.relative_to(_ПАПКА).parts):
            continue
        yield f


def fingerprint() -> str:
    h = hashlib.sha256()
    for f in _iter_package_py():
        try:
            st = f.stat()
        except OSError:
            continue
        rel = f.relative_to(_ПАПКА).as_posix()
        h.update(f"{rel}:{st.st_size}:{st.st_mtime_ns}\n".encode())
    return h.hexdigest()[:16]


LOADED = fingerprint()


def _свежайшая_правка() -> float:
    """Время последнего изменения любого .py пакета (секунды эпохи)."""
    самое = 0.0
    for f in _iter_package_py():
        try:
            самое = max(самое, f.stat().st_mtime)
        except OSError:
            continue
    return самое


def _выдержка_с() -> float:
    try:
        return max(0.0, float(os.environ.get("PADAM_CODE_SETTLE_S", "20")))
    except ValueError:
        return 20.0


def status() -> dict:
    """stale — код на диске разошёлся с загруженным И перестал меняться хотя бы PADAM_CODE_SETTLE_S секунд (20).

    25.11.2026 (0.9.0): Studio на порту 9890 перезапускала свой сервер раз за разом (desktop.log: шесть
    hot_restarted_python_backend и один hot_restart_health_timeout) — файлы её пакета заменялись по одному,
    каждая замена меняла отпечаток, и каждый раз шёл перезапуск (запуск 1,8–10,8 с). Запросы, попавшие на
    перезапуски, ждали 11–22 с — это и был замер Сестры. Теперь серия правок даёт один перезапуск: ждём, пока
    файлы перестанут меняться. Пока не перестали — settling=True, stale=False.
    """
    disk = fingerprint()
    разошлось = disk != LOADED
    тихо_с = time.time() - _свежайшая_правка()
    settling = разошлось and тихо_с < _выдержка_с()
    return {"loaded": LOADED, "disk": disk, "stale": разошлось and not settling, "settling": settling,
            "quiet_seconds": round(тихо_с, 1), "watched_files_count": sum(1 for _ in _iter_package_py())}


def verify_extension_supply_chain(repo_root: str | Path | None = None) -> dict[str, Any]:
    """Проверяет цепочку поставок клиентских расширений (lock-файл VS Code, loopback URL, browser manifest)."""
    root = Path(repo_root).resolve() if repo_root else _ПАПКА.parent
    vsc_dir = root / "extensions" / "vscode-padam"
    if not vsc_dir.is_dir():
        return {"ok": True, "installed_repo": False, "reason": "no_extensions_tree_in_site_packages"}

    lock_path = vsc_dir / "package-lock.json"
    pkg_path = vsc_dir / "package.json"
    ext_path = vsc_dir / "extension.js"
    issues: list[str] = []

    if not lock_path.is_file():
        issues.append("vscode_package_lock_missing")
    if pkg_path.is_file():
        try:
            import json as _json
            pkg = _json.loads(pkg_path.read_text(encoding="utf-8"))
            if "package-lock.json" not in (pkg.get("files") or []):
                issues.append("vscode_files_missing_lockfile")
        except Exception:
            issues.append("vscode_package_json_invalid")
    else:
        issues.append("vscode_package_json_missing")

    loopback_strict = False
    if ext_path.is_file():
        js_txt = ext_path.read_text(encoding="utf-8", errors="ignore")
        loopback_strict = ("127\\.0\\.0\\.1" in js_txt and "localhost" in js_txt)
        if not loopback_strict:
            issues.append("vscode_url_regex_not_loopback_strict")
    else:
        issues.append("vscode_extension_js_missing")

    return {
        "ok": len(issues) == 0,
        "installed_repo": True,
        "vscode_lockfile_present": lock_path.is_file(),
        "vscode_loopback_strict": loopback_strict,
        "issues": issues,
    }
