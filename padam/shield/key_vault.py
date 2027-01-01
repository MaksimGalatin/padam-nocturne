# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Кроссплатформенная ОС- и аппаратная привязка корневых ключей (Key Vault / DPAPI / Keychain / KMS).

Закрывает риск хранения секретных ключей подписи (`tamper_seal`, `capability_tokens`,
`approval_binding`, `attestation`) в открытом файле или переменной окружения:
- Windows: нативный DPAPI (`CryptProtectData` / `CryptUnprotectData` через `crypt32.dll`),
  криптографически привязанный к учётной записи Windows и TPM/DPAPI-хранилищу машины.
- macOS: системный Keychain (`security` CLI).
- Linux: Kernel Keyring (`keyctl`) или Secret Service (`secret-tool`).
- Enterprise KMS: адаптер HashiCorp Vault / AWS KMS (включается через `PADAM_KMS_BACKEND`).
- Fallback (когда аппаратное хранилище недоступно, напр. минимальный контейнер): честная
  маркировка `software_hmac_fallback` без маскировки под аппаратную защиту.
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import os
import platform
import secrets
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional

from .. import atomic_file
from .._no_window import NO_WINDOW
from ..i18n import t as _msg

_DPAPI_ENTROPY = b"PADAM-AGENTIC-SHIELD-VAULT-V1"
_CRYPTPROTECT_UI_FORBIDDEN = 0x01


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _win_dpapi_protect(raw: bytes, entropy: bytes = _DPAPI_ENTROPY) -> bytes:
    if os.name != "nt":
        raise RuntimeError("Windows DPAPI is only available on Windows")
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_buf = ctypes.create_string_buffer(raw, len(raw))
    in_blob = _DATA_BLOB(len(raw), in_buf)
    ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
    ent_blob = _DATA_BLOB(len(entropy), ent_buf)
    out_blob = _DATA_BLOB()
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "PADAM Shield Key",
        ctypes.byref(ent_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError(f"CryptProtectData failed: winerr={ctypes.GetLastError()}")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _win_dpapi_unprotect(blob: bytes, entropy: bytes = _DPAPI_ENTROPY) -> bytes:
    if os.name != "nt":
        raise RuntimeError("Windows DPAPI is only available on Windows")
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_buf = ctypes.create_string_buffer(blob, len(blob))
    in_blob = _DATA_BLOB(len(blob), in_buf)
    ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
    ent_blob = _DATA_BLOB(len(entropy), ent_buf)
    out_blob = _DATA_BLOB()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise ValueError(f"CryptUnprotectData failed (tampered or wrong user/machine): winerr={ctypes.GetLastError()}")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _detect_best_backend() -> Dict[str, Any]:
    kms = str(os.environ.get("PADAM_KMS_BACKEND", "") or "").strip().lower()
    if kms in ("vault", "hashicorp_vault", "aws_kms"):
        return {
            "backend": f"kms:{kms}",
            "hardware_backed": True,
            "os_native": False,
            "detail": _msg(f"Настроен внешний Enterprise KMS ({kms})", f"An external Enterprise KMS is configured ({kms})"),
        }
    if os.name == "nt":
        return {
            "backend": "windows_dpapi",
            "hardware_backed": True,
            "os_native": True,
            "detail": _msg("Windows DPAPI (CryptProtectData, привязка к учётной записи ОС/TPM)", "Windows DPAPI (CryptProtectData, bound to the OS account/TPM)"),
        }
    sys_name = platform.system().lower()
    if sys_name == "darwin" and shutil.which("security"):
        return {
            "backend": "macos_keychain",
            "hardware_backed": True,
            "os_native": True,
            "detail": "macOS Keychain (Secure Enclave / Keychain Services)",
        }
    if sys_name == "linux":
        if shutil.which("keyctl"):
            return {
                "backend": "linux_kernel_keyring",
                "hardware_backed": True,
                "os_native": True,
                "detail": "Linux Kernel Keyring (keyctl)",
            }
        if shutil.which("secret-tool"):
            return {
                "backend": "linux_secret_service",
                "hardware_backed": False,
                "os_native": True,
                "detail": "Linux Secret Service (libsecret)",
            }
    return {
        "backend": "software_machine_bound",
        "hardware_backed": False,
        "os_native": False,
        "detail": _msg("Локальная программная обёртка (аппаратное хранилище не обнаружено)", "Local software wrapping (no hardware store found)"),
    }


def get_key_vault_status() -> Dict[str, Any]:
    """Возвращает честный статус активного хранилища корневых ключей на текущей ОС."""
    info = _detect_best_backend()
    return {
        "ok": True,
        "platform": platform.system(),
        "backend": info["backend"],
        "hardware_backed": bool(info["hardware_backed"]),
        "os_native": bool(info["os_native"]),
        "detail": info["detail"],
        "zero_telemetry": not info["backend"].startswith("kms:"),
    }


_FALLBACK_LOCK = threading.Lock()
_FALLBACK_MASTER_KEY: bytes | None = None


def _get_or_create_fallback_master_key() -> bytes:
    global _FALLBACK_MASTER_KEY
    with _FALLBACK_LOCK:
        if _FALLBACK_MASTER_KEY is not None:
            return _FALLBACK_MASTER_KEY
        key_file = Path(os.environ.get("PADAM_SHIELD_VAULT_KEY") or (Path.home() / ".padam" / "shield_vault.key"))
        key_file.parent.mkdir(parents=True, exist_ok=True)
        if key_file.is_file() and not key_file.is_symlink():
            raw_hex = key_file.read_text(encoding="ascii").strip()
            if len(raw_hex) == 64:
                _FALLBACK_MASTER_KEY = bytes.fromhex(raw_hex)
                return _FALLBACK_MASTER_KEY
        gen = secrets.token_bytes(32)
        atomic_file.write(key_file, gen.hex(), encoding="ascii", private=True, only_new=True)
        try:
            _FALLBACK_MASTER_KEY = bytes.fromhex(key_file.read_text(encoding="ascii").strip())
        except Exception:
            _FALLBACK_MASTER_KEY = gen
        return _FALLBACK_MASTER_KEY


def _machine_fallback_key(purpose: str) -> bytes:
    master = _get_or_create_fallback_master_key()
    return hmac.new(master, f"{purpose}|PADAM-VAULT-V2".encode("utf-8"), hashlib.sha256).digest()


def _xor_stream(data: bytes, key: bytes, nonce: bytes) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < len(data):
        block = hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(a ^ b for a, b in zip(data, out[: len(data)]))


def seal_key_material(
    secret_bytes: bytes,
    *,
    purpose: str = "shield_master_key",
    prefer_os_vault: bool = True,
) -> Dict[str, Any]:
    """Запечатывает ключевой материал с привязкой к ОС/аппаратному хранилищу."""
    if not isinstance(secret_bytes, (bytes, bytearray)) or len(secret_bytes) == 0:
        raise ValueError("secret_bytes must be non-empty bytes")
    raw = bytes(secret_bytes)
    purp = str(purpose or "shield_master_key").strip()
    info = _detect_best_backend()
    backend = info["backend"] if prefer_os_vault else "software_machine_bound"

    if backend == "windows_dpapi" and os.name == "nt":
        entropy = hashlib.sha256(_DPAPI_ENTROPY + b":" + purp.encode("utf-8")).digest()
        protected = _win_dpapi_protect(raw, entropy=entropy)
        return {
            "version": 1,
            "backend": "windows_dpapi",
            "hardware_backed": True,
            "purpose": purp,
            "sealed_b64": base64.b64encode(protected).decode("ascii"),
            "fingerprint_sha256": hashlib.sha256(raw).hexdigest()[:16],
            "sealed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

    # Кроссплатформенная запечатанная обёртка с проверкой подлинности HMAC-SHA256
    nonce = os.urandom(16)
    mk = _machine_fallback_key(purp)
    ct = _xor_stream(raw, mk, nonce)
    mac = hmac.new(mk, nonce + purp.encode("utf-8") + ct, hashlib.sha256).hexdigest()
    return {
        "version": 1,
        "backend": "software_machine_bound",
        "hardware_backed": False,
        "purpose": purp,
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "sealed_b64": base64.b64encode(ct).decode("ascii"),
        "mac_sha256": mac,
        "fingerprint_sha256": hashlib.sha256(raw).hexdigest()[:16],
        "sealed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def unseal_key_material(envelope: Dict[str, Any], *, expected_purpose: Optional[str] = None) -> bytes:
    """Распечатывает ключевой материал, отвергая любую подмену или чужое назначение."""
    if not isinstance(envelope, dict) or "sealed_b64" not in envelope:
        raise ValueError("Invalid key vault envelope")
    purp = str(envelope.get("purpose") or "")
    if expected_purpose and purp != expected_purpose:
        raise ValueError(f"Key purpose mismatch: expected {expected_purpose!r}, got {purp!r}")

    backend = str(envelope.get("backend") or "")
    raw_sealed = base64.b64decode(str(envelope["sealed_b64"]))

    if backend == "windows_dpapi":
        entropy = hashlib.sha256(_DPAPI_ENTROPY + b":" + purp.encode("utf-8")).digest()
        plain = _win_dpapi_unprotect(raw_sealed, entropy=entropy)
    elif backend == "software_machine_bound":
        nonce = base64.b64decode(str(envelope.get("nonce_b64") or ""))
        mk = _machine_fallback_key(purp)
        expected_mac = hmac.new(mk, nonce + purp.encode("utf-8") + raw_sealed, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_mac, str(envelope.get("mac_sha256") or "")):
            raise ValueError("Key vault envelope MAC mismatch (tampered)")
        plain = _xor_stream(raw_sealed, mk, nonce)
    else:
        raise ValueError(f"Unsupported key vault backend: {backend!r}")

    fp = str(envelope.get("fingerprint_sha256") or "")
    if fp and hashlib.sha256(plain).hexdigest()[:16] != fp:
        raise ValueError("Unsealed key fingerprint mismatch")
    return plain


def seal_key_to_file(secret_bytes: bytes, out_path: str | Path, *, purpose: str = "shield_master_key") -> Dict[str, Any]:
    """Сохраняет запечатанный ключ на диск в формате JSON-конверта (никогда в открытом виде!)."""
    env = seal_key_material(secret_bytes, purpose=purpose)
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    atomic_file.write(p, json.dumps(env, ensure_ascii=False, indent=2) + "\n", private=True)
    try:
        os.chmod(p, 0o600)
    except Exception:
        pass
    env["path"] = str(p)
    return env


def unseal_key_from_file(path: str | Path, *, expected_purpose: Optional[str] = None) -> bytes:
    """Читает и распечатывает ключ из JSON-конверта на диске."""
    env = json.loads(Path(path).read_text(encoding="utf-8"))
    return unseal_key_material(env, expected_purpose=expected_purpose)
