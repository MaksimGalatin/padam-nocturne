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
        "PADAM LICENSE 1.2",
        "LicenseRef-PADAM-1.2",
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
        "you may choose to use it under this version 1.2 instead",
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


def test_license_12_protections_0712():
    """07.12.2026, слово Папы: «1.2 лицензия должна быть идеальной… чтобы НИКТО не мог украсть и скопировать».
    10 доработок Веги: 48 мес., порог Small/Large Entity, запрет обучения ИИ и переписывания, клон до Change Date,
    метки, 3x за хостинг, исправление покупкой, агенты и шлюзы, удаление копий, 7 дней для форков."""
    t = _lic()
    for фраза in (
        "forty-eight (48) months after its Release Date",
        "continues to apply unchanged (Section 5(c))",
        "(j) Agents and Intermediaries",
        '"Small Entity" means',
        "(f) Free Use Threshold",
        "(j) Liquidated Damages for Hosting and Redistribution",
        '"Reference Fee" is the annual fee of the Commercial License tier',
        "no less than USD 5,000",
        "as training, fine-tuning, distillation, evaluation or retrieval data",
        "This Section 6(e) ends on that Change Date",
        "17 U.S.C. § 512(g)",
        "(b) Cure by Licensing",
        "seven (7) days after you receive notice",
        "(l) Canary Evidence",
        "never changes that Release's own Change Date in either direction",
        "regardless of how the charge is labeled",
        "(c) Wind-down:",
        "at most once in any twenty-four (24) months",
        "Canaries are passive identifiers only",
        "remove, alter, obfuscate or rewrite any Canary",
        "the period of unlicensed use it concealed is subject to Section 4(j)",
        "a written statement of the claimed breach, period and basis",
        "including unpublished intermediate measurements",
        "(seven (7), fifteen (15) or thirty (30) days)",
        "liquidated damages under Section 4(j) or intellectual-property infringement",
        "4(c), 4(h), 4(i), 4(j), 10(i) and 10(j)",
        "without running the Software for third parties, is not a hosted service",
        "never exempts a Large Entity from the Commercial License fee",
        "code from any Release whose Change Date has passed",
        "in any bundle, container image, installer, executable or other package",
        "never licenses, ratifies or validates any copy, fork, package, hosted service, dataset or machine-learning model",
        "impoundment and destruction of infringing copies, container images, search indexes and trained model weights",
    ):
        assert фраза in t, фраза
    assert "twenty-four (24) months after its Release Date." not in t
