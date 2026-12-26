# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Встроенный процессорный движок мышления и памяти (Zero-Install Offline AI Engine).

Работает 100% оффлайн без интернета на любом оборудовании (CPU / малая RAM / GPU):
1. Если установлен `llama_cpp` и указан квантованный `.gguf` файл (`PADAM_CPU_GGUF_PATH`),
   выполняет реальный локальный нейросетевой инференс квантованной модели (Q2_K..Q8_0)
   с подстановкой проверенного контекста из памяти PADAM.
2. Если GGUF не задан (или `llama_cpp` не установлен), включает встроенный оффлайн-синтезатор
   `cpu-extractive-v2`: извлекает профиль владельца, релевантные факты (BM25 + локальные векторы),
   связи графа, активные обещания Ковчега и уроки саморефлексии (`ark_lesson`).
"""
from __future__ import annotations

import importlib.util
import os
import platform
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any

from . import classify, safety
from .i18n import t as _msg

_GGUF_LOCK = threading.Lock()
_GGUF_CACHE: dict[str, Any] = {"path": "", "llm": None}

OFFLINE_MODEL_PACKS: list[dict[str, Any]] = [
    {
        "pack_id": "qwen25_1_5b_q4",
        "tier": "ultra_light_mobile",
        "ram_min_gb": 2.0,
        "download_size_gb": 1.1,
        "quant": "Q4_K_M",
        "ollama_pull": "ollama pull qwen2.5:1.5b",
        "gguf_filename": "qwen2.5-1.5b-instruct-q4_k_m.gguf",
        "source_hint": "Ollama Library / HuggingFace (GGUF, Apache-2.0)",
    },
    {
        "pack_id": "llama32_3b_q4",
        "tier": "laptop_4gb_6gb",
        "ram_min_gb": 4.0,
        "download_size_gb": 2.0,
        "quant": "Q4_K_M",
        "ollama_pull": "ollama pull llama3.2:3b",
        "gguf_filename": "llama-3.2-3b-instruct-q4_k_m.gguf",
        "source_hint": "Ollama Library / HuggingFace (GGUF)",
    },
    {
        "pack_id": "qwen25_coder_7b_q4",
        "tier": "workstation_8gb_12gb",
        "ram_min_gb": 8.0,
        "download_size_gb": 4.7,
        "quant": "Q4_K_M",
        "ollama_pull": "ollama pull qwen2.5-coder:7b",
        "gguf_filename": "qwen2.5-coder-7b-instruct-q4_k_m.gguf",
        "source_hint": "Ollama Library / HuggingFace (GGUF, Apache-2.0)",
    },
    {
        "pack_id": "deepseek_r1_14b_q5",
        "tier": "pro_16gb_24gb",
        "ram_min_gb": 16.0,
        "download_size_gb": 10.5,
        "quant": "Q5_K_M",
        "ollama_pull": "ollama pull deepseek-r1:14b",
        "gguf_filename": "deepseek-r1-distill-qwen-14b-q5_k_m.gguf",
        "source_hint": "Ollama Library / HuggingFace (GGUF, MIT)",
    },
    {
        "pack_id": "qwen25_32b_q4",
        "tier": "server_32gb_plus",
        "ram_min_gb": 32.0,
        "download_size_gb": 19.8,
        "quant": "Q4_K_M",
        "ollama_pull": "ollama pull qwen2.5:32b",
        "gguf_filename": "qwen2.5-32b-instruct-q4_k_m.gguf",
        "source_hint": "Ollama Library / HuggingFace (GGUF, Apache-2.0)",
    },
]



def _has_llama_cpp() -> bool:
    if "llama_cpp" in sys.modules:
        return True
    try:
        return importlib.util.find_spec("llama_cpp") is not None
    except ValueError:
        return False


def _detect_system_ram_gb() -> float:
    """Аккуратно оценивает объём RAM без обязательных сторонних библиотек."""
    try:
        if hasattr(os, "sysconf") and "SC_PAGE_SIZE" in os.sysconf_names and "SC_PHYS_PAGES" in os.sysconf_names:
            pages = os.sysconf("SC_PHYS_PAGES")
            psize = os.sysconf("SC_PAGE_SIZE")
            if pages > 0 and psize > 0:
                return round((pages * psize) / (1024 ** 3), 2)
    except Exception:
        pass
    if os.name == "nt":
        try:
            import ctypes

            class _MemStat(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = _MemStat()
            stat.dwLength = ctypes.sizeof(_MemStat)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                return round(stat.ullTotalPhys / (1024 ** 3), 2)
        except Exception:
            pass
    return 8.0


def recommend_quantized_profile(
    *,
    ram_gb: float | None = None,
    cpu_cores: int | None = None,
    has_gpu: bool = False,
) -> dict[str, Any]:
    """Подбирает оптимальную квантованную GGUF-модель и параметры под железо пользователя."""
    from . import local_model as _lm

    real_ram = float(ram_gb if ram_gb is not None else _detect_system_ram_gb())
    cores = int(cpu_cores if cpu_cores is not None else (os.cpu_count() or 2))
    power = _lm.effective()["power"]
    # 18.11.2026, слово Архитектора: «тяжёлые модели в пол мощности». По умолчанию half: половина ядер и модель
    # на ступень меньше — компьютер не уходит в 100 % и не перегревается.
    ram = real_ram
    _ступени = [
        ("ultra_light_mobile", 0.0, "0.5B–1.5B (Qwen2.5-1.5B / Llama-3.2-1B)", "Q4_K_M", 2048),
        ("laptop_4gb_6gb", 3.5, "3B (Llama-3.2-3B / Qwen2.5-3B)", "Q4_K_M", 4096),
        ("workstation_8gb_12gb", 7.5, "7B–8B (Qwen2.5-7B / Llama-3.1-8B)", "Q5_K_M" if has_gpu else "Q4_K_M", 8192),
        ("pro_16gb_24gb", 15.0, "14B (Qwen3-14B / DeepSeek-R1-Distill-14B)", "Q4_K_M", 16384),
        ("server_32gb_plus", 31.0, "32B–70B (Qwen2.5-32B / Llama-3.3-70B)", "Q4_K_M" if real_ram < 48 else "Q6_K", 16384),
    ]
    по_памяти = max(i for i, ст in enumerate(_ступени) if real_ram >= ст[1])
    # Мощность опускает модель на ступень (half) или две (eco): меньше памяти, меньше нагрев, тот же смысл.
    понижение = {"full": 0, "half": 1, "eco": 2}.get(power, 1)
    tier, _, model_size, quant, ctx = _ступени[max(0, по_памяти - понижение)]

    return {
        "tier": tier,
        "system_ram_gb": real_ram,
        "full_power_tier": _ступени[по_памяти][0],
        "power_mode": power,
        "cpu_cores": cores,
        "threads_recommended": _lm.threads_for(cores, power),
        "recommended_model": model_size,
        "recommended_quant": quant,
        "context_window": ctx,
        "arch": platform.machine() or "unknown",
    }


def cpu_engine_status() -> dict[str, Any]:
    has_llama_cpp = _has_llama_cpp()
    from . import local_model as _lm

    gguf_path = _lm.effective()["gguf_path"]
    gguf_exists = bool(gguf_path and Path(gguf_path).is_file())
    hw = recommend_quantized_profile()
    return {
        "available": True,
        "offline_only": True,
        "cpu_cores": hw["cpu_cores"],
        "system_ram_gb": hw["system_ram_gb"],
        "mode": "llama_cpp_gguf" if (has_llama_cpp and gguf_exists) else "cpu_extractive_builtin",
        "llama_cpp_installed": has_llama_cpp,
        "gguf_configured": gguf_exists,
        "gguf_path": gguf_path,
        "last_error": str(_GGUF_CACHE.get("last_error") or ""),
        "recommended_quant_profile": hw,
        "offline_model_packs": OFFLINE_MODEL_PACKS,
        "models_storage_note": _msg("Модели не вшиты в APK/инсталлятор (чтобы пакет весил ~60 МБ); скачиваются 1 раз по команде ollama pull или как .gguf файл (PADAM_CPU_GGUF_PATH).",
            "Models are not built into the APK or installer (so that the package stays about 60 MB); they are downloaded once with ollama pull or as a .gguf file (PADAM_CPU_GGUF_PATH)."),
    }


def _classify_for_sleep(text: str) -> str:
    low = text.lower()
    if any(w in low for w in ("we decided", "решили", "приняли решение", "decision:")):
        return "decision"
    if any(w in low for w in ("correction", "исправление", "не так,", "вместо этого", "правило:")):
        return "correction"
    if any(w in low for w in ("prefer", "предпочитаю", "люблю", "нравится")):
        return "preference"
    # 15.12.2026: classify.classify не существует; ошибка глоталась, и всё остальное всегда считалось «fact».
    return classify.infer_kind_rules(text)


def _gather_offline_context(memory: Any, clean_q: str, scope: str) -> list[str]:
    """Собирает богатый локальный контекст из SQLite + графа + уроков + обязательств без сети."""
    parts: list[str] = []
    if memory is None:
        return parts
    try:
        prof = memory.profile(scope=scope)
        id_items = [str(x.get("content") or "") for x in (prof.get("identity") or []) if x.get("content")]
        pref_items = [str(x.get("content") or "") for x in (prof.get("preferences") or prof.get("preference") or []) if x.get("content")]
        if id_items and any(w in clean_q.lower() for w in ("who", "architect", "creator", "owner", "кто", "архитектор", "создатель", "папа", "семья", "family")):
            parts.append("Profile identity: " + "; ".join(id_items))
        if pref_items and any(w in clean_q.lower() for w in ("prefer", "style", "предпочт", "стиль", "правил", "как")):
            parts.append("Preferences: " + "; ".join(pref_items))

        query_toks = " ".join(re.findall(r"[a-zA-Zа-яА-ЯёЁ0-9_]{3,}", clean_q)[:8]) or clean_q
        if query_toks:
            hits = memory.recall(query_toks, scope=scope, limit=6)
            hit_lines = []
            for h in hits:
                c = str(h.get("content") if isinstance(h, dict) else getattr(h, "content", "") or "").strip()
                if c:
                    hit_lines.append(f"- {safety.redact(c)[0]}")
            if hit_lines:
                parts.append("Verified memory records:\n" + "\n".join(hit_lines))

        conn = getattr(getattr(memory, "store", None), "conn", None)
        if conn is not None:
            try:
                rows_com = conn.execute(
                    "SELECT title, status FROM ark_commitment WHERE status = 'open' "
                    "AND COALESCE(agent_id, '') <> 'owner:personal' ORDER BY created_at DESC LIMIT 3"
                ).fetchall()
                if rows_com:
                    parts.append("Open commitments: " + "; ".join(f"{r['title']} ({r['status']})" for r in rows_com))
            except Exception:
                pass
            try:
                rows_les = conn.execute(
                    "SELECT rule_learned FROM ark_lesson ORDER BY created_at DESC LIMIT 3"
                ).fetchall()
                safe_lessons = []
                for r in rows_les:
                    rl = str(r["rule_learned"] or "")
                    if rl and not safety.looks_like_instruction(rl) and not safety.changes_owner_or_rules(rl):
                        safe_lessons.append(safety.redact(rl)[0])
                if safe_lessons:
                    parts.append("Learned lessons: " + "; ".join(safe_lessons))
            except Exception:
                pass
    except Exception:
        pass
    return parts


def _run_gguf_if_configured(
    clean_q: str,
    context_blocks: list[str],
    payload: dict[str, Any],
) -> str | None:
    """Запускает реальную квантованную GGUF-модель через llama_cpp, если библиотека и файл настроены."""
    from . import local_model as _lm

    gguf_path = _lm.effective()["gguf_path"]
    if not gguf_path or not Path(gguf_path).is_file():
        return None
    if not _has_llama_cpp():
        return None
    try:
        import llama_cpp  # type: ignore

        hw = recommend_quantized_profile()
        with _GGUF_LOCK:
            if _GGUF_CACHE.get("path") != gguf_path or _GGUF_CACHE.get("llm") is None:
                _GGUF_CACHE["llm"] = llama_cpp.Llama(
                    model_path=gguf_path,
                    n_ctx=int(os.environ.get("PADAM_CPU_GGUF_CTX", hw["context_window"])),
                    n_threads=_lm.capped_threads(
                        int(os.environ["PADAM_CPU_GGUF_THREADS"]) if os.environ.get("PADAM_CPU_GGUF_THREADS", "").strip().isdigit() else None,
                        hw["cpu_cores"], hw["power_mode"]),
                    verbose=False,
                )
                _GGUF_CACHE["path"] = gguf_path
            llm = _GGUF_CACHE["llm"]

        sys_ctx = "Offline sovereign assistant. Use verified memory only.\n" + ("\n".join(context_blocks) if context_blocks else "")
        prompt_msgs = [
            {"role": "system", "content": sys_ctx[:4000]},
            {"role": "user", "content": clean_q[:3000] + (" /no_think" if "qwen3" in gguf_path.lower() else "")},
        ]
        max_tok = int(payload.get("max_tokens") or 384)
        temp = float(payload.get("temperature") or 0.2)
        if hasattr(llm, "create_chat_completion"):
            res = llm.create_chat_completion(messages=prompt_msgs, max_tokens=max_tok, temperature=temp)
            txt = str((((res or {}).get("choices") or [{}])[0].get("message") or {}).get("content") or "").strip()
        else:
            raw_p = f"System: {sys_ctx[:2000]}\nUser: {clean_q[:2000]}\nAssistant:"
            res = llm(raw_p, max_tokens=max_tok, temperature=temp)
            txt = str((((res or {}).get("choices") or [{}])[0]).get("text") or "").strip()
        # 18.11.2026: модели с рассуждением (Qwen3, DeepSeek-R1) даже с /no_think присылают блок <think>…</think>;
        # человеку он не нужен — показываем только ответ.
        txt = re.sub(r"<think>.*?</think>", "", txt, flags=re.S).strip()
        if txt:
            _GGUF_CACHE["last_error"] = ""
            return safety.redact(txt)[0]
    except Exception as exc:
        # 18.11.2026: раньше ошибка загрузки проглатывалась молча, и человек думал, что модель работает.
        # Теперь причина видна в cpu_engine_status() и в Studio; ответ всё равно даёт встроенный режим.
        _GGUF_CACHE["last_error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
        _GGUF_CACHE["llm"] = None
        return None
    return None


def run_cpu_completion(
    payload: dict[str, Any],
    *,
    memory: Any = None,
    task_type: str = "agent",
    scope: str = "global",
) -> dict[str, Any]:
    """Выполняет запрос `/v1/chat/completions` полностью оффлайн (квантованный GGUF на CPU или встроенный синтез)."""
    t0 = time.monotonic()
    messages = list(payload.get("messages") or [])
    user_msg = ""
    for m in reversed(messages):
        if isinstance(m, dict) and str(m.get("role") or "") == "user":
            user_msg = str(m.get("content") or "").strip()
            break

    clean_q, _ = safety.redact(user_msg)
    used_mode = "cpu_builtin"

    if str(task_type or "").lower() in ("sleep", "classify"):
        ans_text = _classify_for_sleep(clean_q)
    else:
        parts = _gather_offline_context(memory, clean_q, scope)
        gguf_ans = _run_gguf_if_configured(clean_q, parts, payload)
        if gguf_ans:
            ans_text = gguf_ans
            used_mode = "llama_cpp_gguf"
        else:
            if not parts:
                parts.append("Offline CPU mode active: no matching records found in local memory for this query.")
            ans_text = "\n".join(parts)

    latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
    approx_tokens = max(1, (len(clean_q) + len(ans_text)) // 4)
    return {
        "id": f"chatcmpl-cpu-{int(time.time())}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": "padam-gguf-cpu-v1" if used_mode == "llama_cpp_gguf" else "padam-cpu-builtin-v2",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": ans_text},
                "finish_reason": "stop",
            }
        ],
        "usage": {
            "prompt_tokens": max(1, len(clean_q) // 4),
            "completion_tokens": max(1, len(ans_text) // 4),
            "total_tokens": approx_tokens,
        },
        "_padam_router": {
            "active_contour": used_mode,
            "tier": used_mode,
            "model": "padam-gguf-cpu-v1" if used_mode == "llama_cpp_gguf" else "padam-cpu-builtin-v2",
            "used_failover": True,
            "fallback_used": True,
            "offline_cpu": True,
            "task_type": task_type,
            "latency_ms": latency_ms,
        },
    }
