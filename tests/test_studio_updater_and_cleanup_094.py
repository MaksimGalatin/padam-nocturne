# SPDX-License-Identifier: LicenseRef-PADAM-1.1
# -*- coding: utf-8 -*-
"""Регрессионные тесты автообновления (latest.json без BOM) и гарантированной остановки старого python-сервера Studio."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_nsis_hooks_use_native_64bit_ps_and_cim_cleanup() -> None:
    hooks = (ROOT / "desktop" / "tauri" / "windows" / "hooks.nsh").read_text(encoding="utf-8")
    assert r"Sysnative\WindowsPowerShell\v1.0\powershell.exe" in hooks
    assert "Get-CimInstance Win32_Process" in hooks
    assert "backend.pid" in hooks
    assert "padam.api" in hooks
    assert "NSIS_HOOK_POSTUNINSTALL" in hooks


def test_desktop_workflow_writes_latest_json_without_bom_and_guards_sig() -> None:
    wf = (ROOT / ".github" / "workflows" / "desktop-build.yml").read_text(encoding="utf-8")
    assert "UTF8Encoding]::new($false)" in wf
    assert "Set-Content -Encoding utf8 desktop/latest.json" not in wf
    assert "Write-Error" in wf
    assert "Could not fetch a valid release JSON" in wf


def test_tauri_main_rs_has_win_job_object_and_backend_pid_cleanup() -> None:
    src = (ROOT / "desktop" / "tauri" / "src" / "main.rs").read_text(encoding="utf-8")
    assert "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE" in src
    assert "AssignProcessToJobObject" in src
    assert "backend.pid" in src
    assert "cleanup_stale_backend_before_spawn" in src
    assert "write_update_status" in src
