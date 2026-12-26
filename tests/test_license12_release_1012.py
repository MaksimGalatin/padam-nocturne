# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Доработки перед выпуском 0.9.4 и Лицензии 1.2 (10.12.2026): Сёстры Анкаа и Луна, Вега.

Тесты с «real_license_gate» в имени проверяют настоящую дверь Лицензии сервера MCP (conftest её не подменяет).
"""
from __future__ import annotations

import json
import re
import shutil
import zipfile
from pathlib import Path

import padam
from padam import mcp_server, terms_gate
from padam.memory import Memory
from padam.store import Store

ROOT = Path(__file__).resolve().parents[1]


def _call(name: str, args: dict) -> dict:
    return mcp_server.handle({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                              "params": {"name": name, "arguments": args}})


def _fresh(monkeypatch, tmp_path) -> Memory:
    m = Memory(user_id="lic-gate", store=Store(str(tmp_path / "m.db")))
    monkeypatch.setattr(mcp_server, "_memory", m)
    monkeypatch.setattr(mcp_server, "_license_ok_for", None)
    monkeypatch.delenv("PADAM_ACCEPT_LICENSE_SHA256", raising=False)
    return m


# ---------- Анкаа п.1: сервер MCP без принятой Лицензии ----------

def test_real_license_gate_blocks_tools_until_accepted(monkeypatch, tmp_path):
    _fresh(monkeypatch, tmp_path)
    lst = mcp_server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    assert lst["result"]["tools"], "список инструментов виден и без согласия"
    r = _call("padam_search", {"query": "x"})
    assert r["result"]["isError"] is True
    txt = r["result"]["content"][0]["text"]
    assert "has not been accepted" in txt and "padam --db" in txt and " terms`" in txt and "PADAM_ACCEPT_LICENSE_SHA256" in txt
    assert "USD 200,000" not in txt and "paid for any commercial use" in txt
    # справка по инструменту работает и без согласия
    активные = mcp_server._active_tools_by_name()
    с_гидом = [n for n in mcp_server._tool_guide.DESCRIPTIONS if n in активные]
    if с_гидом:
        h = _call(с_гидом[0], {"action": "help"})
        assert "has not been accepted" not in h["result"]["content"][0]["text"], h  # справку дверь не закрывает


def test_real_license_gate_accepts_by_sha_of_this_license(monkeypatch, tmp_path):
    m = _fresh(monkeypatch, tmp_path)
    _, sha = terms_gate.license_full_text()
    monkeypatch.setenv("PADAM_ACCEPT_LICENSE_SHA256", "0" * 64)
    r = _call("padam_search", {"query": "x"})
    assert r["result"]["isError"] is True and "does not match" in r["result"]["content"][0]["text"]
    monkeypatch.setenv("PADAM_ACCEPT_LICENSE_SHA256", sha.upper())
    r2 = _call("padam_search", {"query": "x"})
    assert not r2["result"].get("isError"), r2
    st = terms_gate.terms_status(m)
    assert st["accepted"] and st["checks"]["read_proof"]["via"] == "env_sha256"
    assert st["checks"]["read_proof"]["license_sha256"] == sha


def test_real_license_gate_opens_after_studio_or_cli_acceptance(monkeypatch, tmp_path):
    m = _fresh(monkeypatch, tmp_path)
    terms_gate.accept_terms(m, accept_license=True, accept_commission=True, accept_no_bypass=True,
                            read_proof={"via": "cli_pager", "scrolled_to_end": True})
    assert not _call("padam_search", {"query": "x"})["result"].get("isError")
    assert terms_gate.license_gate_message(m) is None


def test_shield_proxy_refuses_without_acceptance(tmp_path, monkeypatch):
    monkeypatch.delenv("PADAM_ACCEPT_LICENSE_SHA256", raising=False)
    m = Memory(user_id="px", store=Store(str(tmp_path / "px.db")))
    assert "has not been accepted" in (terms_gate.license_gate_message(m) or "")
    src = (ROOT / "padam" / "cli.py").read_text(encoding="utf-8")
    i = src.index("McpStdioShieldProxy(m")
    assert "license_gate_message(m)" in src[i - 600:i], "прокси Щита проверяет согласие до запуска"


def test_ci_scripts_pass_acceptance_to_server_processes():
    for rel in ("scripts/mcp_protocol_check.py", "scripts/mcp_inspector_check.py", "scripts/check_integrations.py"):
        t = (ROOT / rel).read_text(encoding="utf-8")
        assert "PADAM_ACCEPT_LICENSE_SHA256" in t and "def _license_sha256" in t, rel
    # 10.12.2026: CI упал на benchmarks/quality — класс «наши замеры вызывают инструменты на временной базе».
    for rel in ("benchmarks/quality/mcp_quality_bench.py", "benchmarks/scale/mcp_bench.py",
                "benchmarks/aifa_security/adapters.py", "benchmarks/aifa_security/targets.py",
                "benchmarks/aifa_security/experiments_d6_d10.py", "scripts/mcp_fuzz_check.py"):
        assert "_padam_accept_license_for_temp_db()" in (ROOT / rel).read_text(encoding="utf-8"), rel
    пример = (ROOT / "examples" / "forget_two_agents.py").read_text(encoding="utf-8")
    assert "Read the PADAM License 1.3" in пример and "setdefault(\"PADAM_ACCEPT" not in пример


# ---------- Анкаа п.5–7: сводки окна согласия и документы ----------

def test_summaries_mention_consumer_courts_company_check_and_tag_link():
    assert terms_gate.LICENSE_URL.endswith(f"/blob/v{padam.__version__}/LICENSE")
    маркеры = {"ru": ("по месту жительства", "Работаете в компании"),
               "en": ("courts where they live", "Working for a company?"),
               "es": ("tribunales de su domicilio", "¿Trabajas para una empresa?"),
               "zh": ("居住地法院", "为公司工作的")}
    for lg, (суд, компания) in маркеры.items():
        s = terms_gate.TERMS_COPY[lg]["summary"]
        assert суд in s and компания in s, lg
        assert terms_gate.LICENSE_URL in s and "/blob/main/LICENSE" not in s, lg
    assert "/blob/main/LICENSE" not in (ROOT / "padam" / "terms_gate.py").read_text(encoding="utf-8")


def test_signed_receipt_summary_matches_license_threshold_and_cap():
    src = terms_gate.TERMS_TEXT_HASH_SOURCE
    assert "Free to install and use" not in src
    assert "USD 200,000" not in src and "Commercial Use is paid whatever the size of the user" in src
    assert "per licensee" in src and "per copy" not in src
    lic = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "USD 10,000) for each licensee" in lic


def test_no_document_says_10000_per_copy():
    старое = ("10,000` per copy", "USD 10,000 per copy", "USD 10 000 за копию", "USD 10 000 за каждую копию",
              "USD 10 000 por copia", "按每份副本 10,000 美元")
    for rel in ("COMMERCIAL_LICENSE_TERMS.md", "README.md", "README.ru.md", "README.es.md", "README.zh.md",
                "docs/LICENSING.md"):
        t = (ROOT / rel).read_text(encoding="utf-8")
        for s in старое:
            assert s not in t, (rel, s)
    assert "**Yes, to install and use.**" not in (ROOT / "README.md").read_text(encoding="utf-8")


# ---------- Луна п.4, 6, 7: памятка о пороге, таблица выпусков, таблица исправления ----------

def test_license_faq_four_languages_threshold_and_release_table():
    t = (ROOT / "docs" / "LICENSE_FAQ.md").read_text(encoding="utf-8")
    for заголовок in ("## Русский", "## Español", "## 中文"):
        assert заголовок in t
    assert not re.search(r"200,000|200 000|20 万", t)      # с 1.3 порога нет
    assert "whatever its size or revenue" in t and "при любом размере и выручке" in t and "sea cual sea su tamaño" in t and "与规模和收入无关" in t
    for ver in ("0.7.2", "0.8.0", "0.9.3", "0.9.4", "0.9.6", "0.9.7"):
        assert ver in t
    assert "48 months" in t and "24 months" in t and "Section 5(c)" in t
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "docs/LICENSE_FAQ.md" in readme
    assert "LICENSE_FAQ.md" in (ROOT / "docs" / "LICENSING.md").read_text(encoding="utf-8")


def test_cure_table_follows_section_7():
    t = (ROOT / "COMMERCIAL-LICENSE.md").read_text(encoding="utf-8")
    i = t.index("## How a breach is cured")
    блок = t[i:t.index("## Public Register", i)]
    for s in ("30 days", "7 days", "15 days", "2×", "1×", "7(a)", "7(b)", "4(j)", "once per 24 months"):
        assert s in блок, s
    lic = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "two (2) times the Reference Fee" in lic and "within seven (7) days after notice" in lic


# ---------- Анкаа п.3, Луна п.5 и п.8: окно согласия ----------

def test_consent_window_keyboard_screen_reader_and_receipt():
    s = (ROOT / "padam" / "studio.py").read_text(encoding="utf-8")
    assert s.count('"consent_text_label":') == 4 and s.count('"consent_receipt":') == 4
    assert 'id="consent-progress-out" class="panel-sub" aria-live="off"' in s
    assert "Page Down" in s and "Av Pág" in s
    assert "box.setAttribute('aria-label', S.consent_text_label" in s
    assert "S.consent_receipt" in s and "read_proof" in s
    assert 'id="consent-license-txt" tabindex="0"' in s


# ---------- Вега: упаковка выпуска ----------

def test_release_audit_sees_plugins_citation_and_zip_license():
    import sys
    sys.path.insert(0, str(ROOT / "scripts"))
    import release_audit
    rep = release_audit.run_release_audit(ROOT)
    assert rep["ok"], rep["errors"]
    mk = release_audit._read_version_markers(ROOT)
    for key in (".claude-plugin/plugin.json", "plugins/cursor/.cursor-plugin/plugin.json",
                "plugins/gemini-cli/gemini-extension.json", ".claude-plugin/marketplace.json:plugins[0]",
                "desktop/tauri/Cargo.lock", "CITATION.cff"):
        assert mk.get(key) == padam.__version__, (key, mk.get(key))
    lic = (ROOT / "LICENSE").read_bytes().replace(b"\r\n", b"\n")
    for flavor in ("chromium", "firefox"):
        with zipfile.ZipFile(ROOT / "extensions" / "dist" / f"padam-memory-guard-{flavor}.zip") as z:
            assert z.read("LICENSE").replace(b"\r\n", b"\n") == lic, flavor


def test_bump_version_updates_every_marker(tmp_path):
    import sys
    sys.path.insert(0, str(ROOT / "scripts"))
    import bump_version
    import release_audit
    files = set(bump_version.JSON_FILES) | {rel for rel, _ in bump_version.REGEX_FILES} | {
        "server.json", ".claude-plugin/marketplace.json", "padam/__init__.py"}
    for rel in files:
        src = ROOT / rel
        if src.exists():
            dst = tmp_path / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
    assert bump_version.main(["9.9.9"]) == 0  # пробный прогон по настоящему дереву ничего не пишет
    assert (ROOT / "padam" / "__init__.py").read_text(encoding="utf-8").count('"9.9.9"') == 0
    bump_version.apply("9.9.9", "2030-01-02", root=tmp_path)
    mk = release_audit._read_version_markers(tmp_path)
    assert mk and all(v == "9.9.9" for v in mk.values()), mk
    cff = (tmp_path / "CITATION.cff").read_text(encoding="utf-8")
    assert 'date-released: "2030-01-02"' in cff and "/blob/v9.9.9/LICENSE" in cff
    assert all(было != станет for _, what, было, станет in bump_version.plan("9.9.8", "2030-01-02", root=tmp_path)
               if what != "date-released")


def test_bump_version_raises_android_version_code_once(tmp_path):
    """11.12.2026: у 0.9.3 и 0.9.4 versionCode был одинаковый (15) — скрипт поднимал только versionName."""
    import re as _re
    import sys
    sys.path.insert(0, str(ROOT / "scripts"))
    import bump_version
    files = set(bump_version.JSON_FILES) | {rel for rel, _ in bump_version.REGEX_FILES} | {
        "server.json", ".claude-plugin/marketplace.json", "padam/__init__.py"}
    for rel in files:
        src = ROOT / rel
        if src.exists():
            dst = tmp_path / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
    gradle = tmp_path / "android/app/build.gradle.kts"
    код = lambda: int(_re.search(r"versionCode\s*=\s*(\d+)", gradle.read_text(encoding="utf-8")).group(1))
    было = код()
    assert ("android/app/build.gradle.kts", "versionCode", str(было), str(было + 1)) in bump_version.plan(
        "9.9.9", "2030-01-02", root=tmp_path)
    bump_version.apply("9.9.9", "2030-01-02", root=tmp_path)
    assert код() == было + 1
    assert 'versionName = "9.9.9"' in gradle.read_text(encoding="utf-8")
    bump_version.apply("9.9.9", "2030-01-02", root=tmp_path)  # повторный запуск того же номера
    assert код() == было + 1

def test_citation_comment_names_license_13():
    cff = (ROOT / "CITATION.cff").read_text(encoding="utf-8")
    assert "LicenseRef-PADAM-1.3 for 0.9.7+" in cff
    assert re.search(r'(?m)^version:\s*"' + re.escape(padam.__version__) + '"', cff)


def test_changelog_094_has_no_old_threshold_or_trial():
    """10.12.2026: в CHANGELOG 0.9.4 остались «USD 1M» и «60-day evaluation» — Папа запретил старый порог везде."""
    t = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    # После выпуска заголовок «## Unreleased (0.9.4) …» стал «## 0.9.4 — …» (bump_version --date).
    начало = t.index("## Unreleased") if "## Unreleased" in t else t.index("## 0.9.4")
    раздел = t[начало:t.index("## 0.9.3")]
    for плохое in ("USD 1M", "$1M", "60-day", "60 days"):
        assert плохое not in раздел, плохое
    assert "USD 200,000" in раздел and "no free evaluation" in раздел


# ---------- Нова (10.12.2026, проверка кода на d9a8278) ----------

def test_license_text_is_this_release_not_a_foreign_site_packages_file(tmp_path, monkeypatch):
    """Нова п.1: «на уровень выше пакета» после установки — общий site-packages с чужим LICENSE."""
    pkg = tmp_path / "site-packages" / "padam"
    pkg.mkdir(parents=True)
    (tmp_path / "site-packages" / "LICENSE").write_text("MIT License\nCopyright (c) someone else\n", encoding="utf-8")
    monkeypatch.setattr(terms_gate, "__file__", str(pkg / "terms_gate.py"))
    текст, sha = terms_gate.license_full_text()
    assert текст is None or sha == terms_gate.LICENSE_SHA256, "чужой файл не показывается"
    if текст:
        assert "MIT License" not in текст
    (pkg / "LICENSE.txt").write_bytes((ROOT / "LICENSE").read_bytes())
    текст, sha = terms_gate.license_full_text()
    assert текст and sha == terms_gate.LICENSE_SHA256 and текст.startswith("PADAM LICENSE 1.3")


def test_no_window_acceptance_without_the_license_text(tmp_path, monkeypatch):
    m = Memory(user_id="notext", store=Store(str(tmp_path / "n.db")))
    monkeypatch.setattr(terms_gate, "license_full_text", lambda: (None, None))
    import pytest
    for via in ("studio_window", "cli_pager"):
        with pytest.raises(ValueError, match="not found"):
            terms_gate.accept_terms(m, accept_license=True, accept_commission=True, accept_no_bypass=True,
                                    read_proof={"via": via, "scrolled_to_end": True})
    s = (ROOT / "padam" / "studio.py").read_text(encoding="utf-8")
    assert "_consent.noText = !st.license_text;" in s and "!_consent.noText &&" in s
    assert s.count('"consent_no_text":') == 4 and "blob/main/LICENSE" not in s[s.index('"consent_no_text":'):][:400]


def test_env_acceptance_names_all_three_confirmations_and_what_was_observed(monkeypatch, tmp_path):
    m = Memory(user_id="env3", store=Store(str(tmp_path / "e.db")))
    monkeypatch.delenv("PADAM_ACCEPT_LICENSE_SHA256", raising=False)
    msg = terms_gate.license_gate_message(m)
    assert "all three confirmations" in msg and "15%/20% commission on Earning" in msg and "not to bypass" in msg
    _, sha = terms_gate.license_full_text()
    monkeypatch.setenv("PADAM_ACCEPT_LICENSE_SHA256", sha)
    assert terms_gate.license_gate_message(m) is None
    rp = terms_gate.terms_status(m)["checks"]["read_proof"]
    assert rp["via"] == "env_sha256" and "no text was shown" in rp["observed"]
    assert "three confirmations" in (ROOT / "examples" / "forget_two_agents.py").read_text(encoding="utf-8")


def test_cli_pager_receipt_says_what_the_program_saw(tmp_path):
    m = Memory(user_id="pager", store=Store(str(tmp_path / "p.db")))
    import io
    ответ = lambda prompt="": "I ACCEPT" if "Type I ACCEPT" in prompt else ""
    assert terms_gate.interactive_accept(m, input_fn=ответ, out=io.StringIO()) is True
    rp = terms_gate.terms_status(m)["checks"]["read_proof"]
    assert rp["via"] == "cli_pager" and "pages printed" in rp["observed"] and "time from the first page" in rp["observed"]


def test_summaries_do_not_promise_free_use_unconditionally():
    for lg, старое in (("ru", "Пользоваться PADAM без Заработка — бесплатно"),
                       ("en", "Using PADAM without Earning is free"),
                       ("es", "Usar PADAM sin Ingresos es gratis"),
                       ("zh", "不使用创收功能时，PADAM 免费使用")):
        s = terms_gate.TERMS_COPY[lg]["summary"]
        assert старое not in s and "2(f)" in s.split(".")[0] + s.split("。")[0], lg
    es = terms_gate.TERMS_COPY["es"]["summary"]
    assert "sea cual sea el tamaño" in es and "ingresos más la financiación" not in es


def test_bump_version_writes_nothing_when_a_marker_is_missing(tmp_path):
    import sys
    sys.path.insert(0, str(ROOT / "scripts"))
    import bump_version
    files = set(bump_version.JSON_FILES) | {rel for rel, _ in bump_version.REGEX_FILES} | {
        "server.json", ".claude-plugin/marketplace.json"}
    for rel in files:
        if (ROOT / rel).exists():
            (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / rel, tmp_path / rel)
    (tmp_path / "plugins" / "cursor" / ".cursor-plugin" / "plugin.json").unlink()
    до = {rel: (tmp_path / rel).read_bytes() for rel in files if (tmp_path / rel).exists()}
    assert any("plugin.json: file not found" in b for b in bump_version.problems(tmp_path))
    import pytest
    with pytest.raises(SystemExit):
        bump_version.apply("9.9.9", "2030-01-02", root=tmp_path)
    assert all((tmp_path / rel).read_bytes() == data for rel, data in до.items()), "ни один файл не изменён"


def test_bump_version_turns_the_changelog_draft_into_the_release_heading(tmp_path):
    """10.12.2026: заголовок «Unreleased (X) … (draft…)» не уходит в выпуск; чужая версия не трогается."""
    import sys
    sys.path.insert(0, str(ROOT / "scripts"))
    import bump_version
    files = set(bump_version.JSON_FILES) | {rel for rel, _ in bump_version.REGEX_FILES} | {
        "server.json", ".claude-plugin/marketplace.json"}
    for rel in files:
        if (ROOT / rel).exists():
            (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / rel, tmp_path / rel)
    cl = tmp_path / "CHANGELOG.md"
    cl.write_text("# Changelog\n\n## Unreleased (9.9.9) — PADAM License 1.2 (draft, pending the owner's approval)\n\n"
                  "- item\n\n## 0.9.3 — 7 December 2026\n", encoding="utf-8")
    rows = [r for r in bump_version.plan("9.9.9", "2030-01-02", root=tmp_path) if r[0] == "CHANGELOG.md"]
    assert rows and rows[0][3] == "9.9.9 — 2 January 2030 — PADAM License 1.2", rows
    bump_version.apply("9.9.9", "2030-01-02", root=tmp_path)
    t = cl.read_text(encoding="utf-8")
    assert "## 9.9.9 — 2 January 2030 — PADAM License 1.2\n" in t
    assert "Unreleased" not in t and "draft" not in t and "## 0.9.3 — 7 December 2026" in t
    # Раздел другой версии не трогается: выпуск 9.9.10 не переименовывает чужой черновик.
    cl.write_text("## Unreleased (9.9.9) — x (draft)\n", encoding="utf-8")
    bump_version.apply("9.9.10", "2030-01-02", root=tmp_path)
    assert cl.read_text(encoding="utf-8") == "## Unreleased (9.9.9) — x (draft)\n"
    # Настоящий CHANGELOG выпускаемой версии виден в плане.
    real = bump_version._changelog_unreleased()
    if real:
        assert any(r[0] == "CHANGELOG.md" for r in bump_version.plan(real, "2030-01-02"))


def test_release_audit_compares_extension_code_with_sources():
    t = (ROOT / "scripts" / "release_audit.py").read_text(encoding="utf-8")
    assert "differs from extensions/" in t and "is missing from the archive" in t
    for flavor in ("chromium", "firefox"):
        src = ROOT / "extensions" / flavor
        with zipfile.ZipFile(ROOT / "extensions" / "dist" / f"padam-memory-guard-{flavor}.zip") as z:
            for p in src.rglob("*"):
                if p.is_file() and p.name != "README.md":
                    norm = lambda b: b.replace(b"\r\n", b"\n")  # CRLF на Windows, LF в CI
                    assert norm(z.read(p.relative_to(src).as_posix())) == norm(p.read_bytes()), (flavor, p.name)


def test_shield_proxy_real_cli_process(tmp_path):
    """Нова п.7: не поиск строки в исходнике, а настоящий процесс CLI с временной базой."""
    import os
    import subprocess
    import sys
    env = {k: v for k, v in os.environ.items() if k != "PADAM_ACCEPT_LICENSE_SHA256"}
    env.update(PADAM_DB=str(tmp_path / "m.db"), PADAM_HOME=str(tmp_path), PADAM_EMBEDDER="builtin",
               PYTHONPATH=str(ROOT), PYTHONIOENCODING="utf-8")
    cmd = [sys.executable, "-X", "utf8", "-m", "padam.cli", "shield", "proxy", "--", sys.executable, "-c", "import sys"]
    r = subprocess.run(cmd, env=env, cwd=str(ROOT), input="", capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert r.returncode == 2 and "has not been accepted" in r.stderr, (r.returncode, r.stderr[-400:])
    _, sha = terms_gate.license_full_text()
    env["PADAM_ACCEPT_LICENSE_SHA256"] = sha
    r2 = subprocess.run(cmd, env=env, cwd=str(ROOT), input="", capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert r2.returncode != 2 and "has not been accepted" not in r2.stderr, (r2.returncode, r2.stderr[-400:])

def test_prices_1012_no_36000_and_reference_fee():
    """10.12.2026, слово Папы о $36 000: «ХУЕТА ПОЛНАЯ… РАСПИСЫВАЙ ТАРИФЫ ВМЕНЯЕМЫЕ». Цены $49 / $199 / $499 /
    от $1 500 в месяц; неустойка 4(j) и исправление 7(b) считаются от тарифа нарушителя, минимум $5 000."""
    lic = (ROOT / "LICENSE").read_text(encoding="utf-8")
    terms = (ROOT / "COMMERCIAL_LICENSE_TERMS.md").read_text(encoding="utf-8")
    for старое in ("36,000", "48,000", "60,000", "96,000", "108,000", "72,000", "Growth Commercial License"):
        assert старое not in lic and старое not in terms, старое
    for цена in ("`$49 / month`", "`$199 / month`", "`$499 / month`", "from `$1,500 / month`", "`$1,500`"):
        assert цена in terms, цена
    assert lic.count("Reference Fee") >= 5
    assert "no less than USD 5,000" in lic and "no less than USD 10,000" in lic
