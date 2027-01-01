"""31.12.2026: снимать можно только замки агента, чьи процессы на этом компьютере точно мертвы."""
import os
import subprocess
import sys

import pytest

from padam import coop_broker as cb, sibling_registry as sr
from padam.memory import Memory


@pytest.fixture()
def mem(tmp_path, monkeypatch):
    monkeypatch.setenv("PADAM_DB", str(tmp_path / "m.db"))
    monkeypatch.setenv("PADAM_HOME", str(tmp_path))
    return Memory("default")


def _dead_pid():
    p = subprocess.Popen([sys.executable, "-c", "pass"])
    p.wait()
    return p.pid


def _hold(m, agent, sessions):
    for i, pid in enumerate(sessions):
        sr.touch_session(m, session_id=f"{agent}-{i}", agent_id=agent, pid=pid, action="work")
    assert cb.acquire_lease(m, agent, f"file:{agent}", ttl_s=3600)["ok"]
    m.store.conn.execute("UPDATE ark_resource_lease SET acquired_at = acquired_at - 600")
    m.store.conn.commit()
    return cb.reap_stale_leases(m)["dead_pid_reaped_count"]


def test_agent_without_local_pid_keeps_its_lease(mem):
    assert _hold(mem, "cloudsister", [0]) == 0


def test_agent_seen_locally_dead_and_remotely_unknown_keeps_its_lease(mem):
    assert _hold(mem, "mixedsister", [_dead_pid(), 0]) == 0


def test_living_agent_keeps_and_dead_agent_loses(mem):
    assert _hold(mem, "livesister", [os.getpid()]) == 0
    assert _hold(mem, "deadsister", [_dead_pid()]) == 1
