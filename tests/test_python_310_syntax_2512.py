# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Код читается и Python 3.10: в версии 3.12 внутри f-строк разрешили обратную черту и те же кавычки, в 3.10–3.11 это
ошибка синтаксиса, и программа не запускается вовсе (найдено 25.12.2026 полным прогоном на 3.10)."""
from __future__ import annotations

import ast
import io
import sys
import tokenize
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def new_fstring_syntax(source: str) -> list[tuple[int, str]]:
    found, quotes, depth = [], [], []
    for tok in tokenize.generate_tokens(io.StringIO(source).readline):
        kind = tokenize.tok_name[tok.type]
        if kind == "FSTRING_START":
            quote = tok.string.lstrip("rRfFbBuU")
            if quotes and depth[-1] and quote[0] == quotes[-1][0] and len(quotes[-1]) == 1:
                found.append((tok.start[0], "те же кавычки внутри f-строки"))
            quotes.append(quote)
            depth.append(0)
        elif kind == "FSTRING_END":
            quotes.pop()
            depth.pop()
        elif quotes:
            if tok.string == "{" and kind == "OP":
                depth[-1] += 1
            elif tok.string == "}" and kind == "OP":
                depth[-1] -= 1
            elif depth[-1] and kind == "COMMENT":
                found.append((tok.start[0], "комментарий внутри f-строки"))
            elif depth[-1] and kind == "STRING":
                if "\\" in tok.string:
                    found.append((tok.start[0], "обратная черта внутри f-строки"))
                quote = tok.string.lstrip("rRbBuU")
                if len(quotes[-1]) == 1 and quote[0] == quotes[-1]:
                    found.append((tok.start[0], "те же кавычки внутри f-строки"))
    return found


@pytest.mark.skipif(sys.version_info < (3, 12), reason="на 3.10 и 3.11 это проверяет сам разбор файлов")
def test_no_syntax_newer_than_python_310():
    assert new_fstring_syntax('f"{re.sub(r\'\\w\', k)}"\n') and new_fstring_syntax('f"{d["a"]}"\n')
    assert not new_fstring_syntax('f"{d[\'a\']}\\n {x!r:>{w}}"\n')
    bad = []
    for folder in ("padam", "scripts", "redteam", "benchmarks", "tests", "examples"):
        for path in sorted((ROOT / folder).rglob("*.py")):
            source = path.read_text(encoding="utf-8-sig")
            ast.parse(source, str(path), feature_version=(3, 10))
            bad += [f"{path.relative_to(ROOT)}:{line} {why}" for line, why in new_fstring_syntax(source)]
    assert not bad, "\n".join(bad)
