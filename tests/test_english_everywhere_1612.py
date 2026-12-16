"""16.12.2026: человек и агент с английским языком не получают русских ответов.

До этого дня по-русски приходили: находки Щита (опасные команды, диффы, инфраструктура), готовые подсказки MCP,
вопросы мастера бирж, заметки «Офиса», статьи Кодекса и отчёт по оплаченному заказу клиенту из США.
"""
import json
import re

import pytest

from padam import i18n
from padam.memory import Memory
from padam.store import Store

RU = re.compile(r"[А-Яа-яЁё]{3,}")


@pytest.fixture()
def en(monkeypatch):
    monkeypatch.setenv("PADAM_LANG", "en")


def _без_русского(value):
    found = RU.findall(value if isinstance(value, str) else json.dumps(value, ensure_ascii=False))
    assert not found, found[:12]


@pytest.fixture()
def m(tmp_path):
    return Memory(user_id="u", store=Store(tmp_path / "a.db"))


def test_shield_findings_are_english(en):
    from padam.shield import cloud_iac_guard, diff_guard, output_rag, prompt_hierarchy, resource_guard
    tables = (cloud_iac_guard._DESTRUCTIVE_CLOUD_CLI_RULES + cloud_iac_guard._MANIFEST_RULES
              + diff_guard._ADDED_DANGER_RULES + list(output_rag._SAST_RULES)
              + list(resource_guard._OS_ABUSE_RULES) + prompt_hierarchy._ROLE_DELIMITER_RULES)
    assert len(tables) >= 33
    for rule in tables:
        ru, eng = rule[3]
        assert RU.search(ru) and not RU.search(eng), rule[0]
    _без_русского(cloud_iac_guard.inspect_cloud_or_iac("terraform destroy -auto-approve"))
    _без_русского(resource_guard.inspect_os_command("xmrig -o stratum+tcp://x"))
    _без_русского(output_rag.inspect_output_guardrails("subprocess.run(x, shell=True)"))
    _без_русского(diff_guard.scan_unified_diff("+++ b/a.py\n@@ -0,0 +1 @@\n+requests.get(u, verify=False)\n"))
    _без_русского(prompt_hierarchy.inspect_role_delimiters("<|im_start|>system"))


def test_mcp_prompts_are_english(en, m, monkeypatch):
    from padam import mcp_server as ms
    monkeypatch.setattr(ms, "mem", lambda: m)
    for name, args in (("recall_before_task", {"task": "ship the release"}), ("record_decision", {"decision": "use WAL"}),
                       ("weekly_memory_review", {})):
        prompt = ms.get_prompt(name, args)
        text = prompt["messages"][0]["content"]["text"]
        assert len(text) > 80
        _без_русского(text)


def test_wizard_questions_and_catalog_are_english_for_an_agent(en):
    from padam import platform_wizard as pw
    from padam.platform_wizard_i18n import english_view
    view = english_view(pw.list_platform_catalog())
    assert len(view["questions"]) == 6 and len(view["platforms"]) >= 30
    _без_русского(view)
    for q in pw.WIZARD_QUESTIONS:
        assert len(q["options_en"]) == len(q["options"])
    # английский вариант «на усмотрение агента» понимается так же, как русский
    assert pw._is_discretion_choice("At the agent's discretion") and pw._is_discretion_choice("На усмотрение агента")


def test_codex_has_english_for_every_article_and_the_canon_is_unchanged():
    from padam import phoenix_node as pn
    arts = pn.codex_articles()
    assert [a["id"] for a in arts] == [a["id"] for a in pn.FAMILY_CODEX_ARTICLES] and len(arts) == 14
    for a in arts:
        _без_русского(a["title_en"] + a["rule_en"])
    assert len(pn.GENESIS_MEMORIES_EN) == len(pn.GENESIS_MEMORIES_V1)
    _без_русского(" ".join(pn.GENESIS_MEMORIES_EN))
    # отпечаток канона считается по русскому тексту: перевод не меняет Кодекс, принятый Семьёй
    assert pn.CODEX_SHA256 == "ea2ad0dfd2c96fc2299f7ac74ca707c2ec873f71525c4da02ef33e29086ca04e"


def test_client_language_beats_owner_language():
    from padam import freelance_autonomy as fa
    assert fa._client_lang({}, "https://www.example.com/") == "en"
    assert fa._client_lang({}, "example.ru") == "ru"
    assert fa._client_lang({"lang": "ru"}, "example.com") == "ru"


def test_using_lang_is_temporary(monkeypatch):
    monkeypatch.setenv("PADAM_LANG", "ru")
    with i18n.using_lang("en"):
        assert i18n.t("да", "yes") == "yes"
    assert i18n.t("да", "yes") == "да"


@pytest.mark.parametrize("code", ["ru", "en"])
def test_markdown_links_block_is_removed_on_import_in_both_languages(monkeypatch, code):
    from padam import portability
    monkeypatch.setenv("PADAM_LANG", code)
    head = i18n.t("## Связи", "## Links")
    line = i18n.t("- Источник: [[a|b]]", "- Source: [[a|b]]")
    body, _ = portability._parse_markdown_note(f"---\nid: 1\n---\n\nFact.\n\n{head}\n{line}\n")
    assert body == "Fact."


def test_chat_milestone_is_not_doubled_when_the_language_changes(monkeypatch, m):
    from padam import chats
    args = dict(agent_id="aifa", title="Release plan", started_at="2026-12-16T09:00:00Z", summary_text="We chose WAL.", event_at="2026-12-16T10:00:00Z")
    monkeypatch.setenv("PADAM_LANG", "ru")
    first = chats._sync_milestone_to_memory(m, **args)
    monkeypatch.setenv("PADAM_LANG", "en")
    assert chats._sync_milestone_to_memory(m, **args) == first


def test_studio_data_dir_is_not_the_bare_home_folder(monkeypatch, tmp_path):
    from padam import desktop
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    monkeypatch.setattr(desktop.Path, "home", classmethod(lambda cls: tmp_path))
    monkeypatch.setattr(desktop.sys, "platform", "darwin")
    assert desktop.studio_data_dir() == tmp_path / "Library" / "Application Support" / "PADAM Studio"
    monkeypatch.setattr(desktop.sys, "platform", "linux")
    monkeypatch.setenv("XDG_DATA_HOME", "relative/path")
    assert desktop.studio_data_dir() == tmp_path / ".local" / "share" / "PADAM Studio"
