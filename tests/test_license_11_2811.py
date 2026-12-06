# 28.11.2026, Лицензия PADAM 1.1 (слово Папы: «всё довести до идеала, противоречия устранять везде»).
# Тест держит ключевые положения редакции и не даёт вернуться устаревшим формулировкам.
import hashlib
import pathlib
import subprocess

КОРЕНЬ = pathlib.Path(__file__).resolve().parents[1]
APACHE_SHA256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"  # apache.org/licenses/LICENSE-2.0.txt


def _lic():
    return (КОРЕНЬ / "LICENSE").read_text(encoding="utf-8")


def test_license_11_key_clauses():
    t = _lic()
    for фраза in (
        "PADAM LICENSE 1.1",
        "LicenseRef-PADAM-1.1",
        '"Your Infrastructure"',             # облако разрешено
        "continuous-integration runners",
        "Security research and independent testing (safe harbor)",
        "ninety (90) days",
        "8. NOTICES",
        "two (2) business days",
        "Release 0.8.0 also converts to the Apache License",
        "An omitted or late manifest does not postpone conversion",
        "unmodified official binary packages",
        "copyright and patent grants",
        "whichever is lower",
        "These rates apply even if the Platform Terms do not restate them",
        "habitually resides",
        "Platform Terms disputes",
        "@padam/shield",
        "you may choose to use it under this version 1.1 instead",
    ):
        assert фраза in t, фраза


def test_no_outdated_wording_left():
    t = _lic()
    assert "each 0.8.x release" not in t
    assert "signed, non-pre-release" not in t          # «signed» больше не условие перехода в Apache
    assert "(or the maximum lawful rate)" not in t
    файлы = subprocess.run(["git", "ls-files"], cwd=КОРЕНЬ, capture_output=True, text=True, encoding="utf-8").stdout.split()
    for f in файлы:
        if f in ("CHANGELOG.md",) or f.startswith("tests/"):
            continue
        p = КОРЕНЬ / f
        if p.suffix.lower() not in {".md", ".txt", ".py", ".html", ".json", ".toml", ".cff", ".svg", ".yaml", ".yml"} and p.name != "LICENSE":
            continue
        try:
            s = p.read_text(encoding="utf-8")
        except Exception:
            continue
        assert "LicenseRef-PADAM-1.0" not in s, f
        assert "172 countries" not in s, f


def test_section_references_are_valid():
    t = _lic()
    # Ссылки на разделы, которых нет, — дыра в договоре.
    import re
    разделы = set(re.findall(r"(?m)^(\d+)\. [A-Z]", t))
    for номер in re.findall(r"Section (\d+)", t):
        assert номер in разделы, f"ссылка на несуществующий раздел {номер}"


def test_copies_and_apache_texts():
    lic = _lic()
    for копия in ("EULA_AND_COMMERCIAL_TERMS.txt", "extensions/vscode-padam/LICENSE.txt",
                  "packages/npm-padam-mcp/LICENSE", "packages/padam-client/LICENSE"):
        assert (КОРЕНЬ / копия).read_text(encoding="utf-8") == lic, копия
    for apache in (".github/actions/padam-agentic-shield/LICENSE", "packages/padam-shield-js/LICENSE"):
        # Git на Windows может хранить рабочую копию с CRLF — сравниваем официальный текст с LF.
        текст = (КОРЕНЬ / apache).read_bytes().replace(b"\r\n", b"\n")
        assert hashlib.sha256(текст).hexdigest() == APACHE_SHA256, apache
