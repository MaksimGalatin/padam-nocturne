# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Служебная строка из фонового потока, которая не роняет программу при выходе.

26.12.2026. `print` и `sys.stderr.write` держат замок буфера, пока идёт запись. Если в этот миг программа
завершается, фоновый поток замирает вместе с замком, и Python падает: «_enter_buffered_busy: could not acquire
lock … at interpreter shutdown» (Windows, код 3221226505). Здесь строка уходит прямо в канал, мимо буфера.
"""
from __future__ import annotations

import os
import sys


def say(text: str, *, to: str = "stderr") -> None:
    """Печатает строку в `stderr` или `stdout`. Закрытый или отсутствующий канал — не ошибка программы."""
    stream = getattr(sys, to, None)
    if stream is None:          # оконная программа без консоли
        return
    try:
        fd = stream.fileno()
    except (AttributeError, OSError, ValueError):     # поток подменён: тесты, Студия, Android
        fd = None
    try:
        if fd is None:
            stream.write(text + "\n")
            stream.flush()
            return
        data = (text + "\n").replace("\n", os.linesep).encode(getattr(stream, "encoding", None) or "utf-8", "backslashreplace")
        while data:
            data = data[os.write(fd, data):]
    except (OSError, ValueError):
        pass
