# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""28.12.2026: PADAM_HOME действует на все папки, и ничего не теряется, если файл остался на прежнем месте."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from padam import cabinet, demo, paths, payment_gate, signer_service


@pytest.fixture
def places(tmp_path, monkeypatch):
    user, custom = tmp_path / "user", tmp_path / "custom"
    (user / ".padam").mkdir(parents=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: user))
    monkeypatch.setenv("PADAM_HOME", str(custom))
    monkeypatch.delenv("PADAM_CABINET_SESSION_FILE", raising=False)
    monkeypatch.setattr(paths, "_warned", set())
    return user / ".padam", custom


def test_without_padam_home_nothing_changes(places, monkeypatch):
    old, _ = places
    monkeypatch.delenv("PADAM_HOME")
    assert paths.in_home("stop_list.txt") == old / "stop_list.txt"
    assert demo.default_demo_path() == old / "demo.db"


def test_new_folder_is_used_when_there_is_nothing_to_lose(places):
    _, custom = places
    assert paths.in_home("stop_list.txt") == custom / "stop_list.txt"
    assert demo.default_demo_path() == custom / "demo.db"
    assert cabinet._session_path() == custom / "cabinet_session.json"


def test_file_left_in_the_old_folder_is_still_used_and_said_once(places, capsys):
    old, custom = places
    (old / "stop_list.txt").write_text("a@b.c", encoding="utf-8")
    assert paths.in_home("stop_list.txt") == old / "stop_list.txt" == paths.in_home("stop_list.txt")
    assert capsys.readouterr().err.count("stop_list.txt exists only in") == 1
    custom.mkdir()
    (custom / "stop_list.txt").write_text("", encoding="utf-8")
    assert paths.in_home("stop_list.txt") == custom / "stop_list.txt"


def test_payment_rules_ignore_padam_home(places, monkeypatch):
    old, custom = places
    custom.mkdir()
    (custom / "payment_policy.json").write_text("{}", encoding="utf-8")
    monkeypatch.delenv("PADAM_GUARD_DIR", raising=False)
    monkeypatch.delenv("PADAM_PAYMENT_POLICY", raising=False)
    seen = []
    monkeypatch.setattr(payment_gate, "_read_policy_file", lambda p: seen.append(p) or [])
    with pytest.raises(payment_gate.GateError):
        payment_gate.Policy.load()
    assert seen == [old / "payment_policy.json"]
    assert signer_service.folder() == old


@pytest.mark.parametrize("with_db", [False, True])
def test_database_follows_padam_home_unless_padam_db_is_set(tmp_path, with_db):
    env = {k: v for k, v in os.environ.items() if k not in ("PADAM_DB", "PADAM_HOME")}
    env.update(PADAM_HOME=str(tmp_path / "h"), HOME=str(tmp_path), USERPROFILE=str(tmp_path))
    if with_db:
        env["PADAM_DB"] = str(tmp_path / "own.db")
    out = subprocess.run([sys.executable, "-c", "from padam import config; print(config.DB_PATH)"], env=env, capture_output=True, text=True, check=True, cwd=Path(__file__).resolve().parents[1])
    assert Path(out.stdout.strip()) == (tmp_path / "own.db" if with_db else tmp_path / "h" / "memory.db")
