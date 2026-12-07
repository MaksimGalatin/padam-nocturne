# SPDX-License-Identifier: LicenseRef-PADAM-1.1
"""Мост между PADAM Studio / API / MCP и автономным бенчмарком AIFaSecurity (100 критериев, $0)."""
from __future__ import annotations
import threading
import os

import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def aifa_sec_module(name: str):
    """Модуль бенчмарка AIFaSecurity: из установленного пакета (padam.aifa_security — колесо PyPI, APK)
    или из репозитория (benchmarks.aifa_security). ImportError — бенчмарка нет ни там, ни там."""
    import importlib
    root = str(_repo_root())
    if root not in sys.path:
        sys.path.insert(0, root)
    last: Exception | None = None
    for base in ("padam.aifa_security", "benchmarks.aifa_security"):
        try:
            return importlib.import_module(f"{base}.{name}")
        except ModuleNotFoundError as e:
            last = e
    raise ImportError(str(last))


def _aifa_sec_package() -> str:
    """Имя пакета для запуска `python -m <пакет>.run_aifa_sec` в отдельном процессе."""
    return aifa_sec_module("run_aifa_sec").__name__.rsplit(".", 1)[0]


HONEST_NOTE = ("All 100 criteria are deterministic checks without an LLM judge; 100% on PADAM's own code is expected "
               "by design — compare products with --target / --target-path.")


def _honest(rep: dict[str, Any], *, cached: bool, generated_ts: float) -> dict[str, Any]:
    """Grok-аудит 18.11, пп. 5/12/15: свежесть и честная пометка в КАЖДОМ ответе — из кеша и из живого прогона."""
    rep["cached"] = cached
    rep["generated_at"] = datetime.fromtimestamp(generated_ts, tz=timezone.utc).isoformat(timespec="seconds")
    age_h = max(0.0, (time.time() - generated_ts) / 3600.0)
    rep["cache_age_hours"] = round(age_h, 1) if cached else 0.0
    rep["stale"] = bool(cached and age_h > 24)
    rep["honest_note"] = HONEST_NOTE
    return rep


_RUN_LOCK = threading.Lock()


def _run_in_subprocess(root) -> dict[str, Any]:
    import subprocess
    import tempfile
    with tempfile.TemporaryDirectory(prefix="padam_bench_") as td:
        out = os.path.join(td, "r.json")
        env = dict(os.environ, PYTHONPATH=str(root) + os.pathsep + os.environ.get("PYTHONPATH", ""), PYTHONIOENCODING="utf-8")
        cmd = [sys.executable, "-X", "utf8", "-m", _aifa_sec_package() + ".run_aifa_sec", "--out-json", out,
               "--out-html", os.path.join(td, "r.html"), "--out-svg", os.path.join(td, "r.svg")]
        kw = {"creationflags": 0x08000000} if os.name == "nt" else {}   # без окна консоли в приложении
        r = subprocess.run(cmd, cwd=str(root), env=env, capture_output=True, timeout=300, **kw)
        if r.returncode not in (0, 1) or not os.path.exists(out):
            return {"benchmark": "AIFaSecurity/1.0", "status": "error",
                    "error": (r.stderr or r.stdout or b"").decode("utf-8", "replace")[-600:]}
        with open(out, encoding="utf-8") as fh:
            return json.loads(fh.read())


def get_aifa_security_report(*, run_fresh: bool = False, target: str = "padam", target_path: str | None = None) -> dict[str, Any]:
    """Возвращает отчёт AIFaSecurity (из кеша или живого прогона 100 критериев за $0)."""
    root = _repo_root()
    cache_file = root / "benchmarks" / "aifa_security" / "results_aifa_security.json"
    if not run_fresh and target == "padam" and not target_path and cache_file.exists():
        try:
            data = json.loads(cache_file.read_text(encoding="utf-8"))
            return _honest(data, cached=True, generated_ts=cache_file.stat().st_mtime)
        except Exception:
            pass

    try:
        run_aifa_sec = aifa_sec_module("run_aifa_sec")
    except ImportError:
        return {
            "benchmark": "AIFaSecurity/1.0",
            "status": "unavailable",
            "error": "benchmarks/aifa_security package not found in this distribution",
        }

    # 19.11.2026: проверщик «как человек» ловил пустой ответ сервера на «Скачать SARIF» сразу после «Запустить»:
    # прогон внутри процесса сервера временно подменял padam.api._state, и параллельный запрос падал на проверке
    # владельца. Свежий прогон своей памяти теперь идёт в ОТДЕЛЬНОМ процессе и строго по одному (замок).
    if target == "padam" and not target_path and os.environ.get("PADAM_BENCH_INPROC") != "1":
        with _RUN_LOCK:
            return _honest(_run_in_subprocess(root), cached=False, generated_ts=time.time())

    saved_api_state = None
    _api_mod = sys.modules.get("padam.api")
    if _api_mod is not None and hasattr(_api_mod, "_state"):
        saved_api_state = dict(_api_mod._state)
    try:
        rep = run_aifa_sec.run_aifa_security(target=target, target_path=target_path)
    finally:
        if _api_mod is not None and saved_api_state is not None:
            for _k, _v in saved_api_state.items():
                _api_mod._state[_k] = _v
            for _k in list(_api_mod._state.keys()):
                if _k not in saved_api_state:
                    _api_mod._state.pop(_k, None)
    return _honest(rep, cached=False, generated_ts=time.time())
