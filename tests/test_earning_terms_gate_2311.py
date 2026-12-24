"""23.11.2026, Лицензия PADAM 1.0: Заработок закрыт, пока владелец не принял три условия (лицензия, комиссия 15%/20%,
запрет обхода). До этого дня проверка согласия была написана, но не вызывалась ни одним входом в Заработок."""
import pytest

from padam import freelance_autonomy, platform_wizard, terms_gate
from padam.memory import Memory
from padam.store import Store


def _память(tmp_path):
    return Memory(user_id="u", store=Store(str(tmp_path / "m.db")))


def test_без_согласия_заработок_закрыт(tmp_path):
    m = _память(tmp_path)
    assert terms_gate.terms_status(m)["accepted"] is False
    with pytest.raises(PermissionError, match="PADAM License 1.2"):
        freelance_autonomy.run_autopilot_cycle(m)
    with pytest.raises(PermissionError, match="PADAM License 1.2"):
        freelance_autonomy.propose_or_place_bid(m, "нет-заказа")
    with pytest.raises(PermissionError, match="PADAM License 1.2"):
        platform_wizard.one_click_platform_auth(m, platform_id="upwork")


def test_остановить_автопилот_можно_без_согласия(tmp_path):
    m = _память(tmp_path)
    with pytest.raises(PermissionError, match="PADAM License 1.2"):
        freelance_autonomy.set_autopilot_state(m, running=True)
    res = freelance_autonomy.set_autopilot_state(m, running=False)
    assert res.get("autopilot_running") is False


def test_после_согласия_ворота_открыты(tmp_path):
    m = _память(tmp_path)
    terms_gate.accept_terms(m, accept_license=True, accept_commission=True, accept_no_bypass=True)
    assert terms_gate.require_terms_accepted(m)["accepted"] is True
    assert terms_gate.terms_status(m)["terms_version"] == "PADAM_LICENSE_1.2_2026-12-09"


def test_текст_согласия_совпадает_с_лицензией():
    import pathlib
    корень = pathlib.Path(__file__).resolve().parents[1]
    lic = (корень / "LICENSE").read_text(encoding="utf-8")
    assert (корень / "EULA_AND_COMMERCIAL_TERMS.txt").read_text(encoding="utf-8") == lic
    for копия in ("extensions/vscode-padam/LICENSE.txt", "packages/npm-padam-mcp/LICENSE", "packages/padam-client/LICENSE", "padam/LICENSE.txt"):
        assert (корень / копия).read_text(encoding="utf-8") == lic, копия
    for слово in ("15 %", "20 %", "LicenseRef-PADAM-1.2", "0.7.2", "New Mexico"):
        assert слово in lic
    for язык in ("ru", "en", "es", "zh"):
        текст = " ".join([terms_gate.TERMS_COPY[язык]["summary"]] + [c["label"] for c in terms_gate.TERMS_COPY[язык]["checks"]])
        assert "AGPL" not in текст and "GALATIN" not in текст and "15%" in текст and "20%" in текст



def test_лицензия_усилена_по_стандарту_fair_code():
    import pathlib
    корень = pathlib.Path(__file__).resolve().parents[1]
    lic = (корень / "LICENSE").read_text(encoding="utf-8")
    docs_lic = (корень / "docs" / "LICENSING.md").read_text(encoding="utf-8")
    contrib = (корень / "CONTRIBUTING.md").read_text(encoding="utf-8")
    for маркер in (
        "Competing Product",
        "Change Date",
        "forty-eight (48)",
        "Apache License, Version 2.0",
        "PATENT GRANT AND DEFENSIVE TERMINATION",
        "Defensive Termination",
        "DUAL LOCK ON EARNING FEATURES",
        "Platform Terms",
        "No Retroactive Restrictions",
        "Bernalillo County",
        "Severability",
        "contra proferentem",
        "survive",
        "Technological Protection Measures",
        "17 U.S.C.",
        "Mandatory Law Savings Clause",
        "FAR 12.212",
        "English text of this License governs",
        "injunctive and equitable relief",
        "artificially splitting",
        "Unreleased commits on development branches",
        "within GitHub's fork network",
        "documentary verification",
        "red-team and benign corpora",
    ):
        assert маркер in lic, f"Missing in LICENSE: {маркер}"
    assert (корень / "CLA.md").is_file()
    cla = (корень / "CLA.md").read_text(encoding="utf-8")
    assert "CODE Eternal LLC" in cla and "Signed-off-by:" in cla and "Apache-2.0" in cla
    assert "DCO" in contrib and "Signed-off-by:" in contrib and "CLA.md" in contrib
    assert "24 месяца" in docs_lic and "Apache-2.0" in docs_lic and "0.7.2" in docs_lic and "CLA.md" in docs_lic

    assert (корень / ".github" / "PULL_REQUEST_TEMPLATE.md").is_file()
    cit = (корень / "CITATION.cff").read_text(encoding="utf-8")
    # 10.12.2026: версия — из пакета, а не числом в тесте (скрипт scripts/bump_version.py поднимает её везде).
    import padam as _p
    assert "LicenseRef-PADAM-1.2" in cit and f'version: "{_p.__version__}"' in cit
    pc_pkg = (корень / "packages" / "padam-client" / "package.json").read_text(encoding="utf-8")
    assert f'"version": "{_p.__version__}"' in pc_pkg


def test_квитанция_фиксирует_полный_текст_лицензии():
    """03.12.2026: SHA-256 полного LICENSE входит в конспект, а значит и в подписанную квитанцию согласия.
    Поменяли LICENSE и забыли terms_gate — тест падает, и старое согласие не выдаётся за новое."""
    import hashlib
    import pathlib
    корень = pathlib.Path(__file__).resolve().parents[1]
    lic = (корень / "LICENSE").read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(lic).hexdigest() == terms_gate.LICENSE_SHA256
    assert terms_gate.LICENSE_SHA256 in terms_gate.TERMS_TEXT_HASH_SOURCE
    for язык in ("ru", "en", "es", "zh"):
        сводка = terms_gate.TERMS_COPY[язык]["summary"]
        assert "4(h)" in сводка and "aifa.works/terms" in сводка and "LICENSE" in сводка, язык


def test_р5_терминал_листает_весь_текст_до_согласия(tmp_path):
    """09.12.2026, Р5: в терминале полный LICENSE постранично; согласие — только после последней страницы."""
    import io as _io
    m = _память(tmp_path)
    текст, sha = terms_gate.license_full_text()
    assert текст and sha == terms_gate.LICENSE_SHA256
    запросы: list[str] = []

    def ввод(подсказка=""):
        запросы.append(подсказка)
        return "I ACCEPT" if "I ACCEPT" in подсказка else ""

    вывод = _io.StringIO()
    assert terms_gate.interactive_accept(m, input_fn=ввод, out=вывод, page_lines=40) is True
    страниц = (len(текст.split("\n")) + 39) // 40
    # Длинные строки переносятся по ширине окна, поэтому страниц не меньше, чем строк файла на 40.
    assert страниц - 1 <= sum("press Enter" in з for з in запросы) == len(запросы) - 1
    assert вывод.getvalue().count("SPDX identifier: LicenseRef-PADAM-1.2") == 1
    st = terms_gate.terms_status(m)
    assert st["accepted"] is True and st["signature_verified"] is True
    assert st["read_proof"]["via"] == "cli_pager" and st["read_proof"]["scrolled_to_end"] is True
    assert st["read_proof"]["license_sha256"] == sha


def test_р5_отказ_и_чужой_хеш_не_принимаются(tmp_path):
    m = _память(tmp_path)
    assert terms_gate.interactive_accept(m, input_fn=lambda p="": "no", out=__import__("io").StringIO()) is False
    assert terms_gate.terms_status(m)["accepted"] is False
    with pytest.raises(ValueError):
        terms_gate.accept_terms(m, accept_license=True, accept_commission=True, accept_no_bypass=True,
                                read_proof={"via": "studio_window", "scrolled_to_end": True, "license_sha256": "0" * 64})
    assert terms_gate.terms_status(m)["accepted"] is False


def test_флаг_accept_terms_тоже_пишет_хеш_текста(tmp_path):
    """09.12.2026 (Анкаа, раздел 7 Лицензии): при --accept-terms без показа текста квитанция всё равно называет
    принятый текст его SHA-256 — раньше поле оставалось пустым, а Лицензия это обещает."""
    m = _память(tmp_path)
    terms_gate.accept_terms(m, accept_license=True, accept_commission=True, accept_no_bypass=True,
                            read_proof={"via": "--accept-terms", "scrolled_to_end": False})
    st = terms_gate.terms_status(m)
    assert st["accepted"] is True and st["signature_verified"] is True
    assert st["read_proof"]["via"] == "--accept-terms" and st["read_proof"]["scrolled_to_end"] is False
    assert st["read_proof"]["license_sha256"] == terms_gate.LICENSE_SHA256


def test_лицензия_12_вычитка_и_пункты_анкаа():
    """09.12.2026: юридическая вычитка и 12 пунктов Анкаа есть в тексте Лицензии."""
    import pathlib
    t = (pathlib.Path(__file__).resolve().parents[1] / "LICENSE").read_text(encoding="utf-8")
    for фраза in (
        '"Large Entity" means any person (including an individual acting in a trade, business or profession)',
        '"Affiliate" means any person or entity that controls',
        "whose main purpose is to qualify as a Small Entity is disregarded",
        "any installation or use of the Software by a Large Entity or any of its Affiliates",
        "with all copies, containers, replicas, deployments and accounts of that licensee counted as one",
        "he assumes none of them personally",
        "affirmatively accepted this License through the acceptance window",
        "Article 25(1) of the EU eIDAS Regulation",
        "TPMs) to the extent they qualify as such",
        "(m) No Waiver",
        "the same amount that a cure by licensing would cost",
        "no new evaluation period starts",
        "suspend the public distribution or third-party hosting as soon as you receive the notice",
        "but only if Licensor agrees in writing to license that use",
        "including through synthetic data, outputs or logs generated from them",
        "including through nominees, trusts or voting agreements",
        "only that claim or remedy is severed",
        "no single or partial exercise of a right or remedy prevents its further exercise",
    ):
        assert фраза in t, фраза
    assert "equivalent to a signed writing" not in t


def test_лицензия_12_пункты_миры_0912_группа_и_встраивания():
    """09.12.2026, Мира (Очаг #397, #402): прекращение прав у всей группы при умышленном обходе защиты
    и перечень встраиваний в справке о развёртываниях; Анкаа А4 / Луна №6 — политика ИИ в метаданных пакета."""
    import pathlib
    root = pathlib.Path(__file__).resolve().parents[1]
    t = (root / "LICENSE").read_text(encoding="utf-8")
    assert "every Affiliate that knowingly used or benefited from that circumvention, or that controls or is controlled by the person who carried it out" in t
    assert "into which the Software or any Core Engine module is embedded, with a list of the Software components so embedded" in t
    assert '"AI Training Policy"' in (root / "pyproject.toml").read_text(encoding="utf-8")


def test_лицензия_12_вычитка_миры_1012():
    """10.12.2026, Мира (Очаг #438–439): 8 правок — без откупа SaaS без согласия, обычная работа с памятью
    не запрещена 6(d), связывание Affiliate, прекращение по 6(a) только за умысел или невосстановление за 7 дней,
    последствие неостановки в 7(a), определение потребителя, Affiliate с заглавной, точка в 1(a)."""
    import pathlib
    t = (pathlib.Path(__file__).resolve().parents[1] / "LICENSE").read_text(encoding="utf-8")
    for фраза in (
        "A breach of Section 6(b) or 6(c) is not curable by payment unless Licensor agrees in writing",
        "nothing in this Section 6(d) restricts ordinary operation of the Software",
        "You represent that you have authority to bind your Affiliates",
        "not restored within seven (7) days after notice under Section 8",
        "if you do not suspend it, your rights terminate on receipt of the notice",
        "a natural person acting wholly outside any trade, business or profession",
        "any Affiliate or entity acting on your behalf",
        "USA). The copyright owner",
    ):
        assert фраза in t, фраза
    assert "USA), The copyright owner" not in t


def test_лицензия_12_без_бесплатной_пробы_для_крупных_1012():
    """10.12.2026, слово Папы: «ЗАЧЕМ вообще бесплатный период? Плати и пользуйся». Крупным — лицензия сразу."""
    import pathlib
    root = pathlib.Path(__file__).resolve().parents[1]
    t = (root / "LICENSE").read_text(encoding="utf-8")
    assert "There is no free evaluation period for a Large Entity" in t
    assert "sixty (60) days" not in t
    for f in ("README.md", "COMMERCIAL-LICENSE.md", "COMMERCIAL_LICENSE_TERMS.md", "docs/LICENSING.md", "padam/terms_gate.py", "padam/studio_help.py"):
        s = (root / f).read_text(encoding="utf-8")
        assert "60-day evaluation" not in s and "60 дней пробы" not in s, f


def test_лицензия_12_порог_200_тысяч_1012():
    """10.12.2026, решение Папы: бесплатно малым — до USD 200 000 выручки и привлечённых денег за 12 месяцев (как Unity)."""
    import pathlib
    import re
    root = pathlib.Path(__file__).resolve().parents[1]
    t = (root / "LICENSE").read_text(encoding="utf-8")
    assert "less than USD 200,000 in combined gross revenue and funds raised" in t
    assert "1,000,000" not in t
    for f in ("README.md", "README.ru.md", "README.es.md", "README.zh.md", "COMMERCIAL-LICENSE.md", "COMMERCIAL_LICENSE_TERMS.md",
              "docs/LICENSING.md", "padam/terms_gate.py", "padam/studio_help.py"):
        s = (root / f).read_text(encoding="utf-8")
        assert not re.search(r"USD 1M|\$1M|1 млн долл|1,000,000 or more|1 000 000 долл|100 万美元|1 millón de USD", s), f
        assert re.search(r"200,000|200 000|200K|20 万", s), f
