# SPDX-License-Identifier: LicenseRef-PADAM-1.2
# Copyright (c) 2026 Maksim Valentinovich Galatin (Maksim Halatsin). All rights reserved.
"""Доказательство происхождения выпуска: SHA256SUMS всех файлов dist/ и метка времени OpenTimestamps на этот список.

Зачем (PADAM License 1.2, разделы 6(a), 10(l); предложения Анкаа А8 и Луны №9): в споре «кто у кого взял» хеш
выпуска с меткой в блоке Bitcoin показывает, что наш код существовал в этом виде не позже даты метки. Отправляется
только хеш списка, содержимое никуда не уходит; публичные календари OpenTimestamps бесплатны.
Запуск: python scripts/release_provenance.py [папка=dist]  → dist/SHA256SUMS и dist/SHA256SUMS.ots"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path


def main() -> int:
    папка = Path(sys.argv[1] if len(sys.argv) > 1 else "dist")
    файлы = sorted(p for p in папка.iterdir() if p.is_file() and p.name not in ("SHA256SUMS", "SHA256SUMS.ots"))
    if not файлы:
        print(f"нет файлов в {папка}")
        return 1
    строки = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}" for p in файлы]
    сумма = папка / "SHA256SUMS"
    сумма.write_text("\n".join(строки) + "\n", encoding="utf-8")
    from padam import ots
    штамп = ots.stamp(hashlib.sha256(сумма.read_bytes()).digest())
    (папка / "SHA256SUMS.ots").write_bytes(штамп)
    print(f"SHA256SUMS: {len(файлы)} файлов; метка времени: {len(штамп)} байт, совпадает: {ots.matches(штамп, сумма.read_bytes())}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
