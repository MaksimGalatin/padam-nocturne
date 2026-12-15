"""Obsidian/Markdown (14.12.2026): правка с обеих сторон больше не теряется, живая синхронизация по изменениям."""
from padam import obsidian_sync
from padam.memory import Memory
from padam.store import Store


def _mem(tmp_path):
    return Memory(user_id="u", store=Store(tmp_path / "o.db"))


def _set_body(md, body):
    text = md.read_text(encoding="utf-8")
    head = text.split("---", 2)
    md.write_text("---" + head[1] + "---\n" + body + "\n", encoding="utf-8")


def test_правка_с_обеих_сторон_не_теряется(tmp_path):
    m = _mem(tmp_path)
    _, rid = m.remember("The cat is called Murka", kind="fact", origin="user")
    vault = tmp_path / "vault"
    obsidian_sync.sync_obsidian(m, vault, force=True)
    md = next(vault.rglob("*.md"))
    # Правка в памяти и правка в файле — обе после прошлой сверки.
    m.store.execute("UPDATE memory SET content = ? WHERE id = ?", ("The cat is called Murka Petrovna", rid))
    _set_body(md, "The cat is called Murka the Great")
    res = obsidian_sync.sync_obsidian(m, vault, force=True)
    assert len(res["conflicts"]) == 1 and res["conflicts"][0]["id"] == rid
    row = m.store.one("SELECT content FROM memory WHERE id = ?", (rid,))
    assert row["content"] == "The cat is called Murka Petrovna"            # правка в памяти цела
    copy = vault / res["conflicts"][0]["conflict_copy"]
    assert "Murka the Great" in copy.read_text(encoding="utf-8")           # правка из файла цела
    again = obsidian_sync.sync_obsidian(m, vault, force=True)
    assert again["conflicts"] == [] and again["imported"] == 0             # копия не импортируется как заметка
    m.close()


def test_правка_только_в_файле_по_прежнему_применяется(tmp_path):
    m = _mem(tmp_path)
    _, rid = m.remember("The dog is called Sharik", kind="fact", origin="user")
    vault = tmp_path / "vault"
    obsidian_sync.sync_obsidian(m, vault, force=True)
    md = next(vault.rglob("*.md"))
    _set_body(md, "The dog is called Sharik junior")
    res = obsidian_sync.sync_obsidian(m, vault, force=True)
    assert res["conflicts"] == [] and res["updated"] == 1
    assert m.store.one("SELECT content FROM memory WHERE id = ?", (rid,))["content"] == "The dog is called Sharik junior"
    m.close()


def test_живая_синхронизация_ловит_правку_в_папке(tmp_path):
    m = _mem(tmp_path)
    m.remember("Tea is better than coffee", kind="fact", origin="user")
    vault = tmp_path / "vault"
    шаги = []

    def сон(_секунды):
        шаги.append(1)
        if len(шаги) == 1:                                   # первый цикл: человек добавил заметку в папку
            (vault / "new-note.md").write_text("Quito is at 2850 metres above sea level.\n", encoding="utf-8")

    totals = obsidian_sync.watch_obsidian(m, vault, interval=0, settle=0, max_cycles=3, sleep=сон, force=True)
    assert totals["syncs"] >= 2 and totals["imported"] >= 1
    active = [r[0] for r in m.store.query("SELECT content FROM memory WHERE status = 'active'", ())]
    assert any("2850" in c for c in active)
    m.close()


def test_без_изменений_сверка_не_повторяется(tmp_path):
    m = _mem(tmp_path)
    m.remember("Rain in Quito comes in the afternoon", kind="fact", origin="user")
    totals = obsidian_sync.watch_obsidian(m, tmp_path / "v", interval=0, settle=0, max_cycles=5,
                                          sleep=lambda _s: None, force=True)
    assert totals["syncs"] == 1 and totals["cycles"] == 5
    m.close()
