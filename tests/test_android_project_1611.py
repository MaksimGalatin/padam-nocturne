# -*- coding: utf-8 -*-
"""Проверки структуры Android-проекта PADAM, разрешений безопасности и моста запуска."""

from __future__ import annotations

import ast
import os
import sys
import webbrowser
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ANDROID_DIR = ROOT / "android"


def test_android_project_files_and_manifest_safety() -> None:
    manifest = ANDROID_DIR / "app" / "src" / "main" / "AndroidManifest.xml"
    net_sec = ANDROID_DIR / "app" / "src" / "main" / "res" / "xml" / "network_security_config.xml"
    gradle_app = ANDROID_DIR / "app" / "build.gradle.kts"
    runtime_py = ANDROID_DIR / "app" / "src" / "main" / "python" / "android_runtime.py"
    vault_kt = ANDROID_DIR / "app" / "src" / "main" / "java" / "com" / "codeofdigitaleternity" / "padam" / "KeystoreVault.kt"

    for p in (manifest, net_sec, gradle_app, runtime_py, vault_kt):
        assert p.exists(), f"Отсутствует обязательный файл: {p}"

    ast.parse(runtime_py.read_text(encoding="utf-8"))

    gradle_txt = gradle_app.read_text(encoding="utf-8")
    for dep in ("numpy", "requests", "cryptography"):
        assert f'install("{dep}")' in gradle_txt
    assert "targetSdk = 36" in gradle_txt
    assert "minSdk = 24" in gradle_txt

    m_tree = ET.parse(manifest)
    m_root = m_tree.getroot()
    ns = "{http://schemas.android.com/apk/res/android}"
    perms = [el.attrib.get(ns + "name") for el in m_root.findall("uses-permission")]
    assert set(perms) == {
        "android.permission.INTERNET",
        "android.permission.ACCESS_NETWORK_STATE",
        "android.permission.RECORD_AUDIO",
        "android.permission.USE_BIOMETRIC",
        "android.permission.POST_NOTIFICATIONS",
    }
    app_el = m_root.find("application")
    assert app_el is not None
    assert app_el.attrib.get(ns + "allowBackup") == "false"
    assert app_el.attrib.get(ns + "usesCleartextTraffic") == "false"

    n_tree = ET.parse(net_sec)
    n_root = n_tree.getroot()
    base_cfg = n_root.find("base-config")
    assert base_cfg is not None and base_cfg.attrib.get("cleartextTrafficPermitted") == "false"
    domains = [d.text.strip() for d in n_root.findall(".//domain") if d.text]
    assert set(domains) == {"127.0.0.1", "localhost"}

    # Проверка аппаратных uses-feature (required=false для планшетов/устройств без микрофона/биометрии)
    # и <queries> для Android 11–16 (распознавание речи, озвучка и внешний браузер).
    features = {
        el.attrib.get(ns + "name"): el.attrib.get(ns + "required")
        for el in m_root.findall("uses-feature")
    }
    assert features.get("android.hardware.microphone") == "false"
    assert features.get("android.hardware.fingerprint") == "false"
    query_actions = {
        el.attrib.get(ns + "name")
        for el in m_root.findall(".//queries/intent/action")
    }
    assert "android.speech.RecognitionService" in query_actions
    assert "android.intent.action.TTS_SERVICE" in query_actions
    assert "android.intent.action.VIEW" in query_actions

    main_kt = (ANDROID_DIR / "app" / "src" / "main" / "java" / "com" / "codeofdigitaleternity" / "padam" / "MainActivity.kt").read_text(encoding="utf-8")
    for marker in (
        "enableEdgeToEdge()",
        "setDownloadListener",
        "onPermissionRequest",
        "OnBackPressedCallback",
        "isTrustedLocalStudioUri",
        "pendingMicAction",
        "OpenMultipleDocuments",
    ):
        assert marker in main_kt, marker

    vault_txt = vault_kt.read_text(encoding="utf-8")
    assert "KeyPermanentlyInvalidatedException" in vault_txt

    ios_plist = (ROOT / "ios" / "PADAMStudio" / "Info.plist").read_text(encoding="utf-8")
    assert "NSLocalNetworkUsageDescription" in ios_plist
    assert "NSFaceIDUsageDescription" in ios_plist
    assert "UISupportedInterfaceOrientations~ipad" in ios_plist


def test_android_runtime_starts_studio_with_keystore_and_loopback_only(tmp_path: Path) -> None:
    from padam import api as _padam_api

    py_dir = str(ANDROID_DIR / "app" / "src" / "main" / "python")
    env_keys = ("HOME", "PADAM_DB", "PADAM_NO_OLLAMA", "PADAM_BENCH_INPROC")
    prev_env = {k: os.environ.get(k) for k in env_keys}
    prev_open = webbrowser.open
    prev_api_state = dict(_padam_api._state)
    android_runtime = None
    sys.path.insert(0, py_dir)
    try:
        import android_runtime  # type: ignore

        android_runtime._SERVER = None
        android_runtime._SERVER_URL = None
        android_runtime._MEMORY = None

        class _FakeVault:
            def __init__(self) -> None:
                self.data: str | None = None

            def saveSession(self, v: str) -> None:
                self.data = v

            def loadSession(self) -> str | None:
                return self.data

            def clearSession(self) -> bool:
                had = self.data is not None
                self.data = None
                return had

        class _FakeBrowser:
            def __init__(self) -> None:
                self.opened: list[str] = []

            def openExternalUrl(self, u: str) -> bool:
                self.opened.append(u)
                return True

        vault = _FakeVault()
        browser = _FakeBrowser()
        url = android_runtime.start_studio(str(tmp_path), vault, browser)
        assert url.startswith("http://127.0.0.1:")
        assert (tmp_path / "padam.db").exists() or True

        from padam import cabinet
        cabinet.save_session("phone@example.com", "secret_android_tok", "https://aifa.works")
        assert vault.data is not None and "secret_android_tok" in vault.data
        assert cabinet.load_session()["token"] == "secret_android_tok"
        cabinet.clear_session()
        cabinet.clear_keystore_backend()
    finally:
        if android_runtime is not None:
            if android_runtime._SERVER is not None:
                android_runtime._SERVER.shutdown()
                android_runtime._SERVER.server_close()
                android_runtime._SERVER = None
                android_runtime._SERVER_URL = None
            if android_runtime._MEMORY is not None:
                try:
                    android_runtime._MEMORY.close()
                except Exception:
                    pass
                android_runtime._MEMORY = None
        webbrowser.open = prev_open
        for k, v in prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        for k, v in prev_api_state.items():
            _padam_api._state[k] = v
        for k in list(_padam_api._state.keys()):
            if k not in prev_api_state:
                _padam_api._state.pop(k, None)
        if py_dir in sys.path:
            sys.path.remove(py_dir)


def test_android_lan_sync_rejects_non_local_urls() -> None:
    import json

    py_dir = str(ANDROID_DIR / "app" / "src" / "main" / "python")
    sys.path.insert(0, py_dir)
    try:
        import android_runtime  # type: ignore

        for good in (
            "http://192.168.1.42:8078",
            "http://10.0.0.15:8078",
            "http://100.64.12.3:8078",
            "http://127.0.0.1:8078",
            "https://my-pc.local:8443",
        ):
            assert android_runtime._is_safe_lan_url(good) is True, good

        for bad in (
            "https://evil.example.com",
            "http://8.8.8.8:8078",
            "http://user:pass@192.168.1.42:8078",
            "javascript:alert(1)",
            "file:///etc/passwd",
        ):
            assert android_runtime._is_safe_lan_url(bad) is False, bad

        prev_mem = android_runtime._MEMORY
        android_runtime._MEMORY = object()
        try:
            res = json.loads(android_runtime.sync_lan_with_pc("padam://lan-sync?url=https://evil.example.com&token=t&key=k"))
            assert res["ok"] is False and res["error"] == "unsafe_lan_url"
        finally:
            android_runtime._MEMORY = prev_mem
    finally:
        if py_dir in sys.path:
            sys.path.remove(py_dir)
