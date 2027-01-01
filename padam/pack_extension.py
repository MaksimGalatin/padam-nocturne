# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Сборщик Desktop Extension (.mcpb / .dxt) для установки в Claude Desktop двойным кликом."""
from __future__ import annotations

import hashlib
import json
import re
import zipfile
from pathlib import Path
from typing import Any

from . import __version__

_SAFE_UID_RE = re.compile(r"^[A-Za-z0-9._@-]{1,96}$")


def _clean_user_id(user_id: str) -> str:
    uid = str(user_id or "").strip()
    if not uid or not _SAFE_UID_RE.fullmatch(uid):
        raise ValueError("user_id must match [A-Za-z0-9._@-]{1,96}")
    return uid


def build_mcpb_manifest(*, user_id: str = "default") -> dict[str, Any]:
    uid = _clean_user_id(user_id)
    return {
        "dxt_version": "0.2",
        "name": "padam-nocturne",
        "display_name": "PADAM NOCTURNE Memory",
        "version": __version__,
        "description": "Local-first AI memory with prompt-injection quarantine, DLP shield, bi-temporal recall, cognitive rollback, and X-Wing PQC sync.",
        "author": {"name": "Maksim Galatin", "email": "codeofdigitaleternity@gmail.com"},
        "repository": {"type": "git", "url": "https://github.com/MaksimGalatin/padam-nocturne"},
        "license": "LicenseRef-PADAM-1.3",
        "server": {
            "type": "python",
            "entry_point": "padam.mcp_server",
            "mcp_config": {
                "command": "padam-mcp",
                "args": [],
                "env": {
                    "PADAM_DB": "${user_config.db_path}",
                    "PADAM_USER": uid,
                    "PADAM_STRICT": "${user_config.strict_mode}",
                },
            },
        },
        "user_config": {
            "db_path": {
                "type": "string",
                "title": "SQLite Memory Path",
                "description": "Local path to your PADAM SQLite database",
                "default": "~/.padam/memory.db",
                "required": False,
            },
            "strict_mode": {
                "type": "string",
                "title": "Strict Quarantine Mode (0 or 1)",
                "default": "0",
                "required": False,
            },
        },
        "tools_generated": False,
    }


def build_mcpb_bundle(out_path: Path | str, *, user_id: str = "default") -> dict[str, Any]:
    target = Path(out_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    manifest = build_mcpb_manifest(user_id=user_id)
    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    readme_bytes = (
        "PADAM NOCTURNE Desktop Extension (.mcpb)\n"
        "Requires padam-nocturne installed locally (pip install padam-nocturne or uvx).\n"
    ).encode("utf-8")
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, payload in (("manifest.json", manifest_bytes), ("README.txt", readme_bytes)):
            zi = zipfile.ZipInfo(arcname, date_time=(2026, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(zi, payload)
    bundle_sha = hashlib.sha256(target.read_bytes()).hexdigest()
    return {
        "status": "packed",
        "path": str(target),
        "size_bytes": target.stat().st_size,
        "bundle_sha256": bundle_sha,
        "files_count": 2,
        "version": __version__,
    }


def verify_mcpb_bundle(bundle_path: Path | str, *, max_uncompressed_bytes: int = 8 * 1024 * 1024) -> dict[str, Any]:
    """Проверяет целостность .mcpb архива: защита от path traversal, zip-бомб и обязательные поля manifest.json."""
    target = Path(bundle_path)
    if target.is_symlink() or not target.is_file():
        return {"ok": False, "reason": "bundle_missing_or_symlink"}
    bundle_sha = hashlib.sha256(target.read_bytes()).hexdigest()
    total_uncomp = 0
    names: list[str] = []
    try:
        with zipfile.ZipFile(target, "r") as zf:
            infos = zf.infolist()
            if len(infos) > 64:
                return {"ok": False, "reason": "too_many_entries"}
            for info in infos:
                nm = str(info.filename or "")
                parts = Path(nm).parts
                if not nm or nm.startswith(("/", "\\")) or ".." in parts or (len(nm) >= 2 and nm[1] == ":"):
                    return {"ok": False, "reason": f"unsafe_zip_entry:{nm}"}
                total_uncomp += max(0, int(info.file_size))
                if total_uncomp > int(max_uncompressed_bytes):
                    return {"ok": False, "reason": "zip_bomb_size_limit_exceeded"}
                names.append(nm)
            if "manifest.json" not in names:
                return {"ok": False, "reason": "missing_manifest_json"}
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
    except Exception as exc:
        return {"ok": False, "reason": f"invalid_zip_or_manifest:{type(exc).__name__}"}

    if not isinstance(manifest, dict):
        return {"ok": False, "reason": "manifest_not_object"}
    missing = [k for k in ("dxt_version", "name", "version", "server") if k not in manifest]
    if missing:
        return {"ok": False, "reason": f"manifest_missing_keys:{','.join(missing)}"}
    return {
        "ok": True,
        "bundle_sha256": bundle_sha,
        "files": names,
        "version": str(manifest.get("version") or ""),
        "name": str(manifest.get("name") or ""),
    }
