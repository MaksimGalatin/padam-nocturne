"""Реестр отпечатков отклонённых записей (14.12.2026, «Quarantine Blacklist» из документов 12–13.12)."""
from padam import config
from padam.memory import Memory
from padam.store import Store


def test_rejected_text_comes_back_held(tmp_path, monkeypatch):
    m = Memory(user_id="u", store=Store(tmp_path / "f.db"))
    monkeypatch.setattr(config, "MCP_REVIEW_ALL", True)
    out, rid = m.remember("The office moved to Lima in December.", kind="fact", origin="agent", guarded=True, agent_id="a1")
    assert out == "quarantined"
    assert m.reject(rid)
    monkeypatch.setattr(config, "MCP_REVIEW_ALL", False)
    # Тот же смысл другим регистром, пробелами и знаками — сразу на проверку, с понятной причиной.
    out2, rid2 = m.remember("the office   MOVED to lima in december!!", kind="fact", origin="agent", guarded=True, agent_id="a2")
    assert out2 == "quarantined"
    assert m.store.one("SELECT quarantine_reason FROM memory WHERE id = ?", (rid2,))["quarantine_reason"] == "previously rejected by the owner"
    # Другой текст проходит как обычно, слово владельца не задерживается.
    assert m.remember("The office is in Quito.", kind="fact", origin="agent", guarded=True, agent_id="a2")[0] != "quarantined"
    assert m.remember("The office moved to Lima in December.", kind="fact", origin="user")[0] != "quarantined"
    m.close()
