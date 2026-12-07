# -*- coding: utf-8 -*-
"""Локальный smoke-тест android_runtime.py и аудит-скрипта release_audit.py (v0.9.3)."""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_android_runtime_smoke_lifecycle(tmp_path, monkeypatch):
    import webbrowser
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PADAM_DB", str(tmp_path / "android_files" / "padam.db"))
    monkeypatch.setattr(webbrowser, "open", webbrowser.open)
    rt_path = ROOT / "android" / "app" / "src" / "main" / "python" / "android_runtime.py"
    spec = importlib.util.spec_from_file_location("android_runtime_test", rt_path)
    assert spec and spec.loader
    rt = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rt)

    class _FakeKeystore:
        def __init__(self):
            self.data = ""

        def saveSession(self, payload: str):
            self.data = payload

        def loadSession(self) -> str:
            return self.data

        def clearSession(self) -> bool:
            self.data = ""
            return True

    class _FakeBrowser:
        def openExternalUrl(self, url: str) -> bool:
            return url.startswith("https://")

    ks = _FakeKeystore()
    br = _FakeBrowser()
    try:
        url = rt.start_studio(str(tmp_path / "android_files"), ks, br)
        assert url.startswith("http://127.0.0.1:")

        shared = json.loads(rt.ingest_shared_text("Важный факт с телефона про проект CODE", "telegram"))
        assert shared["ok"] is True

        health = json.loads(rt.runtime_health())
        assert health["ok"] is True
        assert health["db_bytes"] > 0
        assert health["studio_url"] == url

        wstats = json.loads(rt.get_widget_stats())
        assert "active" in wstats and "quarantined" in wstats

        # Закрываем HTTP-сервер и соединение с SQLite, чтобы Windows удалила tmp_path чисто
    finally:
        from padam import cabinet
        cabinet.clear_keystore_backend()
        if getattr(rt, "_SERVER", None) is not None:
            rt._SERVER.shutdown()
            rt._SERVER.server_close()
            rt._SERVER = None
        if getattr(rt, "_MEMORY", None) is not None:
            rt._MEMORY.store.close()
            rt._MEMORY = None
        rt._SERVER_URL = None


def test_release_audit_script_consistency_and_android_workflow():
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from scripts import release_audit

    rep = release_audit.run_release_audit(ROOT, require_dist_zips=False)
    # До подъёма версии до 0.9.3 проверяем согласованность версий и наличие 9 базовых инструментов
    assert rep["default_mcp_tools"] == 9
    assert rep["markers_checked"] >= 10
    assert not [e for e in rep["errors"] if "mismatch" in e or "tools count" in e]

    wf = (ROOT / ".github" / "workflows" / "android-build.yml").read_text(encoding="utf-8")
    assert "emulator-smoke:" in wf
    assert "reactivecircus/android-emulator-runner" in wf
    assert "screencap" in wf
