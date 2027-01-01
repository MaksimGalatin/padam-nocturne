"""31.12.2026: отозванная Сестра не возвращается повторной регистрацией; вернуть её может только владелец."""
import pytest

from padam import roles, sibling_registry as sr
from padam.memory import Memory


@pytest.fixture()
def mem(tmp_path, monkeypatch):
    monkeypatch.setenv("PADAM_DB", str(tmp_path / "m.db"))
    monkeypatch.setenv("PADAM_HOME", str(tmp_path))
    return Memory("default")


def _status(m, a):
    return m.store.one("SELECT status, permission_role FROM ark_sibling_agent WHERE agent_id = ?", (a,))


def test_revoked_sister_cannot_register_again(mem):
    sr.register_sibling(mem, "badsister")
    assert sr.revoke_sibling(mem, "badsister", reason="compromised")["revoked"]
    for again in ("badsister", " BadSister "):
        with pytest.raises(PermissionError):
            sr.register_sibling(mem, again, permission_role="maintainer")
    with pytest.raises(PermissionError):
        sr.heartbeat_sibling(mem, "badsister")
    assert _status(mem, "badsister")["status"] == "revoked"


def test_only_owner_reinstates(mem):
    sr.register_sibling(mem, "sister", permission_role="maintainer")
    sr.revoke_sibling(mem, "sister")
    helper = roles.ActorContext(role="contributor", subject="x", workspace_id="w")
    with pytest.raises(PermissionError):
        sr.reinstate_sibling(mem, "sister", actor=helper)
    assert sr.reinstate_sibling(mem, "sister")["reinstated"]
    assert _status(mem, "sister")["permission_role"] == "contributor"
    assert sr.register_sibling(mem, "sister")["ok"]
    assert not sr.reinstate_sibling(mem, "sister")["reinstated"]
