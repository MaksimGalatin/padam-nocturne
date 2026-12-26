"""Квитанция забвения: подпись Ed25519 над каноническим JSON и деревья «до» и «после» (25.12.2026)."""
import copy
import hashlib
import json
import random
import sqlite3
import subprocess
import sys
import threading

import pytest

from padam import cli, erase, receipt_proof as rp
from padam.memory import Memory
from padam.store import Store


def _память(tmp_path, n=0):
    m = Memory("owner", store=Store(str(tmp_path / "p.db")))
    ids = [m.remember(f"запись номер {i} про дело {i * 7919}", kind="fact") for i in range(n)]
    return m, ids


def _id(x):
    return x[1] if isinstance(x, tuple) else x


def test_receipt_is_valid_and_binds_the_text(tmp_path):
    m, ids = _память(tmp_path, 9)
    текст = m.store.one("SELECT content FROM memory WHERE id = ?", (_id(ids[4]),))["content"]
    assert m.revoke(_id(ids[4]))
    r = json.loads(json.dumps(m._last_receipt))
    v = rp.verify(r, text=текст)
    assert v["ok"], v
    p = r["erasure_proof"]
    assert (p["records_before"], p["records_after"], len(p["steps"])) == (9, 8, 1)
    assert p["steps"][0]["leaf_after"] == r["leaf_forget_hex"]
    assert not rp.verify(r, text=текст + "!")["ok"]
    assert not rp.verify(r, text=текст, public_key_b64="AAAA")["ok"]


def test_every_edited_field_breaks_the_receipt(tmp_path):
    m, ids = _память(tmp_path, 6)
    m.revoke(_id(ids[0]))
    r = json.loads(json.dumps(m._last_receipt))
    for поле in rp._ПОЛЯ_ТЕЛА:
        плохая = copy.deepcopy(r)
        плохая[поле] = "x" if плохая[поле] != "x" else "y"
        assert not rp.verify(плохая)["ok"], поле
    for мусор in (None, [], {}, "x", {"format": rp.FORMAT, "signature": {}}, {"format": rp.FORMAT, "signature": {"value": 5}}):
        assert not rp.verify(мусор)["ok"]


def test_resigned_receipt_with_a_hidden_change_fails(tmp_path):
    """Даже с настоящим ключом нельзя выдать другое дерево «после» за следствие стирания одной записи."""
    m, ids = _память(tmp_path, 6)
    m.revoke(_id(ids[1]))
    r = json.loads(json.dumps(m._last_receipt))
    тело = {k: r[k] for k in rp._ПОЛЯ_ТЕЛА}
    тело["erasure_proof"] = copy.deepcopy(тело["erasure_proof"])
    тело["erasure_proof"]["root_after"] = "00" * 32
    s = rp.sign(тело, b"k" * 32)
    assert not rp.verify({**s["signed"], "signature": s["signature"]})["ok"]


def test_receipt_from_the_list_stays_signed_and_chained(tmp_path):
    m, ids = _память(tmp_path, 5)
    for i in ids[:3]:
        assert m.revoke(_id(i))
    все = list(reversed(m.forget_receipts()))
    все.sort(key=lambda r: r["previous_receipt_sha256"] is not None)
    assert len(все) == 3 and all(rp.verify(r)["ok"] for r in все)
    по_хешу = {rp.digest({k: r[k] for k in rp._ПОЛЯ_ТЕЛА}): r for r in все}
    assert sum(r["previous_receipt_sha256"] in по_хешу for r in все) == 2
    assert all("content_salt_hex" not in r for r in все)


def test_nothing_in_the_database_lets_anyone_guess_the_text(tmp_path):
    m, _ = _память(tmp_path, 3)
    секрет = "код от сейфа 4821"
    i = _id(m.remember(секрет, kind="fact"))
    m.revoke(i)
    соль = m._last_receipt["content_salt_hex"]
    m.store.flush()
    строка = sqlite3.connect(tmp_path / "p.db").execute("SELECT proof_json FROM forget_receipt").fetchone()[0]
    assert соль not in строка and секрет not in строка
    простые = {hashlib.sha256(секрет.encode()).hexdigest(), hashlib.sha256(b"\x00" + hashlib.sha256(секрет.encode()).digest()).hexdigest()}
    assert not any(х in строка for х in простые)


@pytest.mark.parametrize("n", [1, 2, 3, 4, 5, 7, 8, 9, 16, 17, 33])
def test_tree_replace_equals_a_rebuilt_tree(n):
    r = random.Random(n)
    листья = [r.randbytes(32) for _ in range(n)]
    д = rp.Tree(листья)
    for _ in range(12):
        i = r.randrange(n)
        assert rp._climb(листья[i], д.path(i)) == д.root
        листья[i] = r.randbytes(32)
        д.replace(i, листья[i])
        assert д.root == rp.Tree(листья).root


def test_canonical_json_matches_rfc_8785_strings():
    # Пример строк из RFC 8785, раздел 3.2.2.2; ключи в квитанции только ASCII.
    v = {"b": "\u20ac$\u000f\u000aA'\u0042\u0022\u005c\\\"/", "a": [True, None, False, 10]}
    assert rp.canonical(v) == '{"a":[true,null,false,10],"b":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'.encode()
    for плохое in (1.5, 2 ** 60, {"ключ": 1}, {1: 2}, float("nan"), b"x"):
        with pytest.raises(ValueError):
            rp.canonical(плохое)


def test_old_database_gets_the_column_and_old_receipts_say_unsigned(tmp_path):
    m, ids = _память(tmp_path, 2)
    m.revoke(_id(ids[0]))
    m.store.execute("UPDATE forget_receipt SET proof_json = NULL", ())
    m.store.close()
    c = sqlite3.connect(tmp_path / "p.db")
    c.execute("ALTER TABLE forget_receipt DROP COLUMN proof_json")
    c.commit(); c.close()
    m = Memory("owner", store=Store(str(tmp_path / "p.db")))
    r = m.forget_receipts()[0]
    assert r["signature"] is None and r["signature_note"] and not rp.verify(r)["ok"]
    assert m.revoke(_id(ids[1])) and rp.verify(m._last_receipt)["ok"]


def test_many_records_at_once_keep_roots_without_steps(tmp_path, monkeypatch):
    m, _ = _память(tmp_path, 3)
    monkeypatch.setattr(rp, "MAX_STEPS", 0)
    i = _id(m.remember("ещё одна", kind="fact"))
    m.revoke(i)
    v = rp.verify(json.loads(json.dumps(m._last_receipt)))
    assert v["ok"] and [c["ok"] for c in v["checks"]] == [True, None]
    monkeypatch.setattr(rp, "MAX_RECORDS", 1)
    j = _id(m.remember("и ещё одна", kind="fact"))
    m.revoke(j)
    assert "root_before" not in m._last_receipt["erasure_proof"] and rp.verify(m._last_receipt)["ok"]


def test_parallel_forgets_all_get_valid_receipts(tmp_path):
    m, ids = _память(tmp_path, 24)
    ошибки = []

    def стереть(i):
        try:
            assert m.revoke(_id(i))
        except Exception as e:                       # noqa: BLE001
            ошибки.append(e)
    потоки = [threading.Thread(target=стереть, args=(i,)) for i in ids[:12]]
    [x.start() for x in потоки]; [x.join() for x in потоки]
    assert not ошибки
    все = m.forget_receipts()
    assert len(все) == 12 and all(rp.verify(r)["ok"] for r in все)
    assert sorted(r["erasure_proof"]["records_after"] for r in все) == list(range(12, 24))


def test_cli_saves_and_verifies(tmp_path):
    import os
    env = {**os.environ, "PADAM_DB": str(tmp_path / "c.db"), "PADAM_HOME": str(tmp_path), "PYTHONUTF8": "1", "PADAM_LANG": "ru"}

    def padam(*a):
        return subprocess.run([sys.executable, "-m", "padam", *a], env=env, capture_output=True, text=True, encoding="utf-8", timeout=120)
    m = Memory(store=Store(env["PADAM_DB"]))
    i = _id(m.remember("проба квитанции", kind="fact")); m.store.close()
    файл = tmp_path / "r.json"
    r = padam("forget", i, "--receipt", str(файл))
    assert r.returncode == 0 and файл.exists(), r.stderr + r.stdout
    (tmp_path / "t.txt").write_text("проба квитанции", encoding="utf-8", newline="")
    r = padam("verify-receipt", str(файл), "--text-file", str(tmp_path / "t.txt"))
    assert r.returncode == 0 and "Квитанция верна." in r.stdout and "Квитанцию подписала эта память." in r.stdout, r.stdout + r.stderr
    d = json.loads(файл.read_text(encoding="utf-8")); d["wiped_count"] = 99
    файл.write_text(json.dumps(d), encoding="utf-8")
    r = padam("verify-receipt", str(файл))
    assert r.returncode == 1 and "верить нельзя" in r.stdout
    assert padam("verify-receipt", str(tmp_path / "нет.json")).returncode == 2
