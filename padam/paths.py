# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Где лежат файлы PADAM: папка PADAM_HOME, а без неё ~/.padam.

Правила платежей (payment_policy.json) и папка подписчика сюда не входят намеренно: переменную окружения
может подменить агент, а эти файлы принадлежат владельцу. У них свои переменные со своими проверками.
"""

import os
import sys
from pathlib import Path

_warned: set[Path] = set()


def in_home(*parts: str) -> Path:
    """Путь внутри папки PADAM. Файл, который есть только на прежнем месте, берётся оттуда с предупреждением:
    смена папки не должна молча терять память или стоп-лист."""
    old = Path.home().joinpath(".padam", *parts)
    custom = os.environ.get("PADAM_HOME", "").strip()
    if not custom:
        return old
    new = Path(custom).expanduser().joinpath(*parts)
    if new.exists() or not old.exists():
        return new
    if old not in _warned:
        _warned.add(old)
        print(f"PADAM_HOME is set, but {parts[-1]} exists only in {old.parent}. PADAM keeps using it there. "
              f"To move it, close PADAM and copy it to {new.parent}.", file=sys.stderr)
    return old
