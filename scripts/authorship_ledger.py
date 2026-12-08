# SPDX-License-Identifier: LicenseRef-PADAM-1.2
# Copyright (c) 2026 Maksim Valentinovich Galatin (Maksim Halatsin). All rights reserved.
"""Ведомость авторства по модулям для регистрации авторского права в США (раздел 6 плана защиты 1.2).

Для каждого файла padam/*.py по истории git: сколько коммитов, первая и последняя дата, сколько коммитов отмечены
участием ИИ (трейлер Co-Authored-By с именем модели) и строки, которые можно описать как человеческий вклад.
Колонку «Вклад человека» заполняет только автор (Максим Галатин): выбор архитектуры, постановка задач, отбор и правка.
Бюро авторского права США требует раскрыть и исключить материал, созданный ИИ; эта ведомость — исходные факты для этого.
Запуск: python scripts/authorship_ledger.py [--out ПУТЬ.md]"""
from __future__ import annotations

import argparse
import collections
import re
import subprocess
from pathlib import Path

ИИ = re.compile(r"Co-Authored-By:\s*(Claude|Gemini|GPT|ChatGPT|Copilot|Antigravity|Opus|Sonnet|Fable)", re.I)


def история(корень: Path) -> list[tuple[str, str, str, list[str]]]:
    out = subprocess.run(
        ["git", "log", "--name-only", "--format=@@%H|%ad|%B%x00", "--date=short", "--", "padam"],
        cwd=корень, capture_output=True, text=True, encoding="utf-8", check=True).stdout
    записи = []
    for блок in out.split("@@")[1:]:
        шапка, _, файлы = блок.partition("\x00")
        h, d, тело = (шапка.split("|", 2) + ["", ""])[:3]
        записи.append((h, d, тело, [f for f in файлы.split() if f.endswith(".py")]))
    return записи


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="")
    a = ap.parse_args()
    корень = Path(__file__).resolve().parents[1]
    стат = collections.defaultdict(lambda: {"n": 0, "ai": 0, "first": "9999", "last": "0000"})
    for h, d, тело, файлы in история(корень):
        ai = bool(ИИ.search(тело))
        for f in файлы:
            s = стат[f]; s["n"] += 1; s["ai"] += ai
            s["first"] = min(s["first"], d); s["last"] = max(s["last"], d)
    строки = ["| Файл | Коммитов | С отметкой ИИ | Первый | Последний | Вклад человека (заполняет автор) |",
              "|---|---|---|---|---|---|"]
    for f in sorted(стат):
        s = стат[f]
        строки.append(f"| {f} | {s['n']} | {s['ai']} | {s['first']} | {s['last']} | |")
    всего = sum(s["n"] for s in стат.values()); ии = sum(s["ai"] for s in стат.values())
    текст = ("# Ведомость авторства PADAM по модулям\n\n"
             f"Файлов: {len(стат)}. Изменений файлов: {всего}, из них с отметкой участия ИИ: {ии}.\n\n"
             "Отметка ИИ — трейлер Co-Authored-By с именем модели в сообщении коммита; её отсутствие не доказывает, "
             "что ИИ не участвовал. При регистрации материал, созданный ИИ, раскрывается и исключается.\n\n"
             + "\n".join(строки) + "\n")
    if a.out:
        Path(a.out).write_text(текст, encoding="utf-8")
        print(f"записано: {a.out} — файлов {len(стат)}, изменений {всего}, с ИИ {ии}")
    else:
        print(текст)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
