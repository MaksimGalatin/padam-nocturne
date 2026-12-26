"""Тесты защиты ключей записей паролем (padam/keyvault.py).

Каждый тест — одно обещание модуля: ключ в базе не лежит открытым, неверный
пароль ловится сразу, обёртку нельзя переставить на чужую запись, старая база
защищается без остатков открытых ключей в файле, смена пароля не теряет ключи,
право на забвение работает как прежде.
"""
import base64
import json

import pytest

from padam import anchor, keyvault
from padam.memory import Memory
from padam.store import Store

ПАРОЛЬ = "долгая ночь перед годовщиной"


@pytest.fixture
def mem(tmp_path):
    m = Memory(user_id="test", store=Store(tmp_path / "t.db"))
    anchor.ensure_schema(m)
    yield m
    m.close()


def _fake(calls):
    def up(payload, tags):
        calls["payload"] = payload
        return "AR_TX_1"

    def anc(memo):
        return "SIG_1", 1
    return up, anc


def _ключи(mem):
    return {r["memory_id"]: r["key_ref"] for r in mem.store.query("SELECT memory_id, key_ref FROM anchor_key")}


def test_new_keys_are_wrapped_and_records_still_decrypt(mem):
    keyvault.enable(mem, ПАРОЛЬ)
    mem.remember("номер дома бабушки — 14")
    calls = {}
    up, anc = _fake(calls)
    anchor.run_l3(mem, uploader=up, anchorer=anc)
    refs = _ключи(mem)
    assert refs and all(v.startswith("w1:") for v in refs.values()), "в базе нет ни одного открытого ключа"
    rec = json.loads(calls["payload"])["records"][0]
    assert anchor.decrypt(base64.b64decode(rec["data"]), anchor.key_for(mem, rec["id"])) == "номер дома бабушки — 14"


def test_locked_without_passphrase_and_env_unlocks(mem, monkeypatch):
    keyvault.enable(mem, ПАРОЛЬ)
    mem.remember("запись")
    anchor.ensure_keys(mem)
    mid = next(iter(_ключи(mem)))
    keyvault.lock(mem)
    monkeypatch.delenv(keyvault.ENV, raising=False)
    with pytest.raises(keyvault.Locked):
        anchor.key_for(mem, mid)
    monkeypatch.setenv(keyvault.ENV, ПАРОЛЬ)
    assert len(anchor.key_for(mem, mid)) == 32


def test_wrong_passphrase_is_caught_before_use(mem):
    keyvault.enable(mem, ПАРОЛЬ)
    keyvault.lock(mem)
    with pytest.raises(keyvault.WrongPassphrase):
        keyvault.unlock(mem, "не тот пароль")
    assert not getattr(mem, "_kek", None), "неверный пароль не оставляет ключа в памяти"


def test_wrapped_key_cannot_be_moved_to_another_record(mem):
    keyvault.enable(mem, ПАРОЛЬ)
    mem.remember("первая запись")
    mem.remember("вторая запись, совсем о другом")
    anchor.ensure_keys(mem)
    (a, ref_a), (b, _) = list(_ключи(mem).items())[:2]
    mem.store.execute("UPDATE anchor_key SET key_ref = ? WHERE memory_id = ?", (ref_a, b))
    with pytest.raises(keyvault.KeyVaultError):
        anchor.key_for(mem, b)
    assert len(anchor.key_for(mem, a)) == 32


def test_protect_existing_leaves_no_plain_key_in_the_file(mem, tmp_path):
    mem.remember("старая запись до защиты")
    mem.remember("ещё одна старая запись")
    anchor.ensure_keys(mem)
    старые = _ключи(mem)
    assert all(not v.startswith("w1:") for v in старые.values()), "до защиты ключи открыты (прежнее поведение)"
    plain_bytes = {mid: bytes.fromhex(v) for mid, v in старые.items()}

    итог = keyvault.protect_existing(mem, ПАРОЛЬ)
    assert итог == {"enabled_now": True, "wrapped": 2, "plain_left": 0}
    for mid, v in _ключи(mem).items():
        assert v.startswith("w1:")
        assert anchor.key_for(mem, mid) == plain_bytes[mid], "ключ тот же — шифротексты в Arweave читаются"

    mem.store.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    файлы = [tmp_path / "t.db", tmp_path / "t.db-wal"]
    сырьё = b"".join(f.read_bytes() for f in файлы if f.exists())
    for hex_key in старые.values():
        assert hex_key.encode() not in сырьё, "открытая копия ключа осталась в файле базы"


def test_protect_twice_is_harmless_and_checks_passphrase(mem):
    mem.remember("запись")
    anchor.ensure_keys(mem)
    keyvault.protect_existing(mem, ПАРОЛЬ)
    keyvault.lock(mem)
    assert keyvault.protect_existing(mem, ПАРОЛЬ)["wrapped"] == 0
    keyvault.lock(mem)
    with pytest.raises(keyvault.WrongPassphrase):
        keyvault.protect_existing(mem, "чужой пароль")


def test_revoke_still_destroys_wrapped_key(mem):
    keyvault.enable(mem, ПАРОЛЬ)
    mem.remember("то, что человек попросил забыть")
    anchor.ensure_keys(mem)
    mid = next(iter(_ключи(mem)))
    assert mem.revoke(mid)
    assert anchor.key_for(mem, mid) is None
    assert _ключи(mem)[mid] == anchor.DESTROYED


def test_rekey_keeps_keys_and_old_passphrase_stops_working(mem):
    mem.remember("запись один")
    mem.remember("запись два, о другом")
    anchor.ensure_keys(mem)
    keyvault.protect_existing(mem, ПАРОЛЬ)
    до = {mid: anchor.key_for(mem, mid) for mid in _ключи(mem)}
    assert keyvault.rekey(mem, ПАРОЛЬ, "новый пароль") == 2
    keyvault.lock(mem)
    with pytest.raises(keyvault.WrongPassphrase):
        keyvault.unlock(mem, ПАРОЛЬ)
    keyvault.unlock(mem, "новый пароль")
    assert {mid: anchor.key_for(mem, mid) for mid in _ключи(mem)} == до


def test_old_database_without_vault_works_as_before(mem):
    mem.remember("запись в базе без защиты")
    anchor.ensure_keys(mem)
    mid, ref = next(iter(_ключи(mem).items()))
    assert not keyvault.is_enabled(mem)
    assert anchor.key_for(mem, mid) == bytes.fromhex(ref)


def test_empty_passphrase_rejected(mem):
    with pytest.raises(keyvault.KeyVaultError):
        keyvault.enable(mem, "")


def test_protect_existing_400_keys_no_residue_in_free_pages(mem, tmp_path):
    """На двух записях SQLite переписывает страницу целиком, и утечку не видно.
    На 400 ключах без VACUUM в свободных страницах остаётся ~1/6 открытых ключей
    (замер 08.10.2026: 66 из 400) — этот тест падает, если VACUUM убрать."""
    import secrets
    from padam.store import now_iso
    with mem.store.conn:
        for i in range(400):
            mem.store.conn.execute(
                "INSERT INTO anchor_key (memory_id, key_ref, shard_count, threshold, created_at) VALUES (?, ?, 1, 1, ?)",
                (f"id{i}", secrets.token_bytes(32).hex(), now_iso()))
    mem.store.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    старые = list(_ключи(mem).values())
    assert keyvault.protect_existing(mem, ПАРОЛЬ)["wrapped"] == 400
    сырьё = b"".join(p.read_bytes() for p in tmp_path.iterdir() if p.name.startswith("t.db"))
    assert sum(k.encode() in сырьё for k in старые) == 0


# --- 25.12.2026: смена пароля переносит всё, что им завёрнуто -----------------------------------------------------------

def test_rekey_carries_connector_tokens_wallet_secrets_and_device_key(mem):
    from padam import connectors, family_admin, pqc_sync
    from padam.connectors.base import decrypt_token
    keyvault.enable(mem, ПАРОЛЬ)
    mem.remember("ключ записи тоже переносится", kind="fact")
    assert anchor.ensure_keys(mem) == 1
    connectors.configure_connector(mem, "github", token="ghx-" + "a1B2" * 9, enabled=True)
    family_admin._ensure_tables(mem)
    секрет = family_admin._wrap_wallet_secret(mem, "w-1", "wallet words")
    mem.store.execute("INSERT INTO owner_wallet_secrets (wallet_id, user_id, network, secret_format, secret_enc, backup_confirmed, created_at) "
                      "VALUES ('w-1', 'test', 'SOLANA', 'text', ?, 0, 'now')", (секрет,))
    mem.store.execute("INSERT INTO owner_wallet_secrets (wallet_id, user_id, network, secret_format, secret_enc, backup_confirmed, created_at) "
                      "VALUES ('w-2', 'test', 'SOLANA', 'text', ?, 0, 'now')", ("w1:" + "ab" * 40,))   # старая метка, ключ базы
    устройство = None
    try:
        устройство = pqc_sync.ensure_local_identity(mem).export_seeds()
    except pqc_sync.PqcSyncError:
        pass      # на этой сборке cryptography нет постквантовых ключей

    assert keyvault.rekey(mem, ПАРОЛЬ, "новый пароль") == 1

    другой = Memory(user_id="test", store=Store(mem.store.path))
    keyvault.unlock(другой, "новый пароль")
    ряд = другой.store.one("SELECT token_enc FROM connector_state WHERE provider = 'github'")
    assert decrypt_token(другой, "github", ряд["token_enc"]).startswith("ghx-")
    кош = {r["wallet_id"]: r["secret_enc"] for r in другой.store.query("SELECT * FROM owner_wallet_secrets")}
    assert keyvault.read_form(другой, "wallet:w-1", кош["w-1"]) == b"wallet words"
    assert кош["w-2"] == "w1:" + "ab" * 40
    if устройство:
        assert pqc_sync.ensure_local_identity(другой).export_seeds() == устройство
    другой.close()


def test_rekey_checks_the_old_passphrase_even_when_open(mem):
    keyvault.enable(mem, ПАРОЛЬ)
    with pytest.raises(keyvault.WrongPassphrase):
        keyvault.rekey(mem, "не тот", "новый пароль")
    with pytest.raises(keyvault.KeyVaultError):
        keyvault.rekey(mem, ПАРОЛЬ, "   ")
    assert keyvault.wrap(mem, "m", bytes(32))      # хранилище осталось открытым прежним паролем


def test_another_open_program_does_not_use_the_old_passphrase(mem):
    другой = Memory(user_id="test", store=Store(mem.store.path))
    keyvault.enable(mem, ПАРОЛЬ)
    keyvault.unlock(другой, ПАРОЛЬ)
    keyvault.rekey(mem, ПАРОЛЬ, "новый пароль")
    with pytest.raises(keyvault.Locked):
        keyvault.wrap(другой, "m", bytes(32))
    keyvault.unlock(другой, "новый пароль")
    assert keyvault.unwrap(mem, "m", keyvault.wrap(другой, "m", bytes(32))) == bytes(32)
    другой.close()


def test_rekey_refuses_before_the_first_write_when_it_meets_an_unknown_secret(mem):
    keyvault.enable(mem, ПАРОЛЬ)
    mem.remember("запись", kind="fact")
    anchor.ensure_keys(mem)
    до = _ключи(mem)
    mem.store.script("CREATE TABLE later_feature (id TEXT, token_enc TEXT)")
    mem.store.execute("INSERT INTO later_feature VALUES ('x', ?)", (keyvault.wrap(mem, "later", b"s"),))
    with pytest.raises(keyvault.KeyVaultError, match="later_feature.token_enc"):
        keyvault.rekey(mem, ПАРОЛЬ, "новый пароль")
    assert _ключи(mem) == до
    keyvault.unlock(mem, ПАРОЛЬ)


def test_empty_passphrase_is_refused(mem):
    for пусто in ("", "   "):
        with pytest.raises(keyvault.KeyVaultError):
            keyvault.protect_existing(mem, пусто)
    assert not keyvault.is_enabled(mem)
