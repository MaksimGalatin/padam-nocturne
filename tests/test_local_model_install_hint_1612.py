# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""16.12.2026: совет «как поставить движок» подходит тому Python, на котором работает Studio."""
from __future__ import annotations

import importlib.util
import sys

from padam import local_model


def test_hint_names_the_running_python(monkeypatch):
    monkeypatch.setattr(importlib.util, "find_spec", lambda name, *a: object())
    assert local_model._install_command() == f'"{sys.executable}" -m pip install llama-cpp-python'


def test_hint_for_the_desktop_app_without_pip(monkeypatch):
    monkeypatch.setattr(importlib.util, "find_spec", lambda name, *a: None)
    cmd = local_model._install_command()
    assert cmd.startswith("pip install padam-nocturne") and cmd.endswith("padam studio")
