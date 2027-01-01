# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Настройки локальной модели: мощность, файл GGUF, найденные модели Ollama (18.11.2026).

решение владельца 18.11.2026.

Почему отдельный файл, а не переменные окружения: человек в Studio нажимает кнопку, и выбор должен пережить
перезапуск. Переменные окружения (PADAM_CPU_POWER, PADAM_CPU_GGUF_PATH, PADAM_CPU_GGUF_THREADS) по-прежнему
сильнее файла — так их могут задать опытные пользователи и клиенты MCP.

Мощность:
- eco  — четверть ядер, модель на две ступени меньше: тихо и прохладно;
- half — половина ядер, модель на ступень меньше (по умолчанию): компьютер остаётся отзывчивым;
- full — все ядра минус одно, полная модель: только по явному выбору человека.

Расход: $0. Модель работает на процессоре этого компьютера, ничего не отправляется наружу. Скачивание модели —
отдельное действие человека (файл GGUF или `ollama pull`); этот модуль ничего не скачивает.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from . import atomic_file

POWER_MODES = ("eco", "half", "full")
DEFAULT_POWER = "half"
_RAM_SHARE = {"eco": 0.25, "half": 0.5, "full": 1.0}


def settings_path() -> Path:
    base = Path(os.environ.get("PADAM_HOME") or (Path.home() / ".padam"))
    return base / "local_model.json"


def load() -> dict[str, Any]:
    try:
        data = json.loads(settings_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    power = data.get("power") if data.get("power") in POWER_MODES else DEFAULT_POWER
    return {"power": power, "gguf_path": str(data.get("gguf_path") or "")}


def save(*, power: str | None = None, gguf_path: str | None = None) -> dict[str, Any]:
    cur = load()
    if power is not None:
        if power not in POWER_MODES:
            raise ValueError(f"power must be one of {', '.join(POWER_MODES)}")
        cur["power"] = power
    if gguf_path is not None:
        p = str(gguf_path).strip()
        if p:
            path = Path(p).expanduser()
            if not path.is_absolute() or not path.is_file():
                raise ValueError("gguf_path must be an existing absolute file path")
            with open(path, "rb") as fh:
                if fh.read(4) != b"GGUF":
                    raise ValueError("the file is not a GGUF model")
            p = str(path.resolve())
        cur["gguf_path"] = p
    sp = settings_path()
    sp.parent.mkdir(parents=True, exist_ok=True)
    atomic_file.write(sp, json.dumps(cur, ensure_ascii=False, indent=2))
    return cur


def effective() -> dict[str, Any]:
    """Итоговые настройки: переменные окружения сильнее файла."""
    s = load()
    env_power = os.environ.get("PADAM_CPU_POWER", "").strip().lower()
    env_path = os.environ.get("PADAM_CPU_GGUF_PATH", "").strip()
    return {
        "power": env_power if env_power in POWER_MODES else s["power"],
        "gguf_path": env_path or s["gguf_path"],
        "power_from": "env" if env_power in POWER_MODES else "settings",
        "gguf_from": "env" if env_path else ("settings" if s["gguf_path"] else "none"),
    }


def threads_for(cores: int, power: str) -> int:
    cores = max(1, int(cores))
    if power == "eco":
        return max(1, cores // 4)
    if power == "full":
        return max(1, cores - 1 if cores > 2 else cores)
    return max(1, cores // 2)


def ram_budget(ram_gb: float, power: str) -> float:
    """Сколько памяти «отдаём» модели при выборе её размера: в режиме half модель на ступень меньше."""
    return float(ram_gb) * _RAM_SHARE.get(power, 0.5)


def capped_threads(requested: int | None, cores: int, power: str) -> int:
    """Ручное число потоков (PADAM_CPU_GGUF_THREADS) не может превысить «все ядра минус одно»."""
    ceiling = max(1, cores - 1 if cores > 2 else cores)
    if requested is None:
        return threads_for(cores, power)
    return max(1, min(int(requested), ceiling))


def ollama_models_dir() -> Path:
    env = os.environ.get("OLLAMA_MODELS", "").strip()
    return Path(env) if env else Path.home() / ".ollama" / "models"


def _safe_blob_path(root: Path, digest: str) -> Path | None:
    """Строго валидирует digest манифеста Ollama против path traversal (sha256:hex)."""
    import re as _re

    d = str(digest or "").strip().lower()
    if not _re.fullmatch(r"sha256:[0-9a-f]{1,128}", d):
        return None
    blobs_dir = (root / "blobs").resolve()
    cand = (blobs_dir / d.replace(":", "-")).resolve()
    try:
        if not cand.is_relative_to(blobs_dir):
            return None
    except AttributeError:
        return None
    return cand


def check_ollama_model_health(models_dir: str | Path | None = None) -> list[dict[str, Any]]:
    """Проверяет целостность всех локальных моделей Ollama на диске (без сети)."""
    root = Path(models_dir) if models_dir else ollama_models_dir()
    lib = root / "manifests" / "registry.ollama.ai" / "library"
    report: list[dict[str, Any]] = []
    if not lib.is_dir():
        return report
    for manifest in sorted(p for p in lib.glob("*/*") if p.is_file()):
        name = f"{manifest.parent.name}:{manifest.name}"
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            report.append({"name": name, "healthy": False, "reason": "bad_manifest", "missing_blobs": []})
            continue
        layers = data.get("layers") or []
        model_layer = next((x for x in layers if str(x.get("mediaType", "")).endswith("image.model")), None)
        if not model_layer:
            continue
        missing: list[str] = []
        bad_gguf = False
        model_size = 0
        for layer in layers:
            digest = str(layer.get("digest") or "")
            if not digest:
                continue
            blob = _safe_blob_path(root, digest)
            if blob is None or not blob.is_file():
                missing.append(digest)
                continue
            if layer is model_layer:
                try:
                    model_size = blob.stat().st_size
                    with open(blob, "rb") as fh:
                        if fh.read(4) != b"GGUF":
                            bad_gguf = True
                except OSError:
                    bad_gguf = True
        is_embed = any(w in name for w in ("embed", "bge-", "nomic"))
        healthy = (not missing) and (not bad_gguf)
        report.append({
            "name": name,
            "kind": "embedding" if is_embed else "chat",
            "healthy": healthy,
            "size_gb": round(model_size / 1e9, 2),
            "missing_blobs": missing,
            "reason": ("missing_blobs" if missing else ("bad_gguf" if bad_gguf else "ok")),
        })
    return report


def list_ollama_models(models_dir: str | Path | None = None) -> list[dict[str, Any]]:
    """Модели Ollama, уже скачанные на диск: их слой модели — это обычный файл GGUF без расширения."""
    root = Path(models_dir) if models_dir else ollama_models_dir()
    lib = root / "manifests" / "registry.ollama.ai" / "library"
    found: list[dict[str, Any]] = []
    if not lib.is_dir():
        return found
    for manifest in sorted(p for p in lib.glob("*/*") if p.is_file()):
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        layer = next((x for x in data.get("layers", []) if str(x.get("mediaType", "")).endswith("image.model")), None)
        if not layer:
            continue  # облачные модели (например *-cloud) не хранят веса на диске
        blob = _safe_blob_path(root, str(layer.get("digest", "")))
        if blob is None or not blob.is_file():
            continue
        try:
            with open(blob, "rb") as fh:
                if fh.read(4) != b"GGUF":
                    continue
        except OSError:
            continue
        name = f"{manifest.parent.name}:{manifest.name}"
        is_embed = any(w in name for w in ("embed", "bge-", "nomic"))
        # resolve() даёт настоящий регистр пути на диске — тот же, что сохраняет save(); иначе в списке дубль
        found.append({"name": name, "path": str(blob.resolve()), "size_gb": round(blob.stat().st_size / 1e9, 2),
                      "kind": "embedding" if is_embed else "chat", "source": "ollama"})
    return found


def list_gguf_files(extra_dirs: list[str | Path] | None = None) -> list[dict[str, Any]]:
    dirs = [Path(os.environ.get("PADAM_HOME") or (Path.home() / ".padam")) / "models", *(Path(d) for d in (extra_dirs or []))]
    out: list[dict[str, Any]] = []
    for d in dirs:
        if not d.is_dir():
            continue
        for f in sorted(d.glob("*.gguf")):
            out.append({"name": f.name, "path": str(f.resolve()), "size_gb": round(f.stat().st_size / 1e9, 2), "kind": "chat", "source": "gguf"})
    return out


def _install_command() -> str:
    """16.12.2026: у приложения Studio свой Python без pip, и совет «pip install llama-cpp-python» ставил пакет в другой
    Python, который Studio не видит. Там показывается команда, после которой модель действительно включится."""
    import importlib.util
    import sys

    if importlib.util.find_spec("pip") is None:
        return "pip install padam-nocturne llama-cpp-python && padam studio"
    return f'"{sys.executable}" -m pip install llama-cpp-python'


def overview(extra_dirs: list[str | Path] | None = None) -> dict[str, Any]:
    """Всё для экрана Studio: что выбрано, что найдено, здоровье локальных моделей Ollama."""
    from . import cpu_engine

    eff = effective()
    status = cpu_engine.cpu_engine_status()
    models = [m for m in list_ollama_models() if m["kind"] == "chat"] + list_gguf_files(extra_dirs)
    ollama_health = check_ollama_model_health()
    broken_models = [h for h in ollama_health if not h.get("healthy")]
    cores = status["cpu_cores"]
    return {
        "power": eff["power"],
        "power_modes": [{"id": p, "threads": threads_for(cores, p)} for p in POWER_MODES],
        "gguf_path": eff["gguf_path"],
        "llama_cpp_installed": status["llama_cpp_installed"],
        "mode": status["mode"],
        "cpu_cores": cores,
        "system_ram_gb": status["system_ram_gb"],
        "recommended": status["recommended_quant_profile"],
        "models_found": models,
        "ollama_health": ollama_health,
        "ollama_broken_models": broken_models,
        "ollama_health_ok": not broken_models,
        "last_error": status.get("last_error", ""),
        "install_command": _install_command(),
        "offline_ready": bool(models) and (not broken_models),
        "next_step": (
            "install" if not status["llama_cpp_installed"]
            else "choose_model" if not eff["gguf_path"]
            else "ready"
        ),
        "cost_usd": 0.0,
    }


def recommend_offline_model_profile(extra_dirs: list[str | Path] | None = None) -> dict[str, Any]:
    """Подбирает оптимальный профиль локальной оффлайн-LLM ($0) под RAM и ядра CPU этого ПК."""
    ov = overview(extra_dirs)
    ram_gb = float(ov.get("system_ram_gb") or 4.0)
    cores = int(ov.get("cpu_cores") or 2)
    if ram_gb >= 24.0:
        tier = "workstation"
        rec_chat = "qwen2.5:14b"
        quant = "Q4_K_M"
        ctx_tokens = 16384
    elif ram_gb >= 12.0:
        tier = "standard"
        rec_chat = "qwen2.5:7b"
        quant = "Q4_K_M"
        ctx_tokens = 8192
    elif ram_gb >= 6.0:
        tier = "compact"
        rec_chat = "qwen2.5:3b"
        quant = "Q4_K_M"
        ctx_tokens = 4096
    else:
        tier = "micro"
        rec_chat = "llama3.2:1b"
        quant = "Q4_0"
        ctx_tokens = 2048
    found = ov.get("models_found") or []
    return {
        "ok": True,
        "hardware_tier": tier,
        "system_ram_gb": ram_gb,
        "cpu_cores": cores,
        "recommended_chat_model": rec_chat,
        "recommended_embed_model": "nomic-embed-text",
        "recommended_quant": quant,
        "recommended_context_tokens": ctx_tokens,
        "recommended_threads": threads_for(cores, str(ov.get("power") or "half")),
        "ram_budget_gb": ram_budget(ram_gb, str(ov.get("power") or "half")),
        "local_models_detected": len(found),
        "offline_ready": bool(ov.get("offline_ready")),
        "ollama_health_ok": bool(ov.get("ollama_health_ok")),
        "cost_usd": 0.0,
    }
