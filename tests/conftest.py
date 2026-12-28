"""Тесты не трогают живую Ollama на этой машине.

Найдено 09.11.2026: если на порту 11434 отвечала Ollama, набор звал её сам — она грузила модель
(отдельный процесс llama-server, нагрузка на процессор), а поиск по смыслу находил то, чего встроенный
метод не находит, и два теста падали. Набор зависел от того, что запущено на компьютере, и на GitHub
(где Ollama нет) вёл себя иначе, чем дома. Теперь везде встроенный метод, как на GitHub.

Живая проверка с настоящей Ollama — только явно: PADAM_TEST_LIVE_OLLAMA=1.
Тесты, которым нужна «включённая» Ollama, по-прежнему подменяют её сами (monkeypatch).
"""

import os

import pytest

from padam import config, embeddings

# 15.12.2026: ответы Щита, магазинов и мастеров теперь на языке пользователя. Тесты сверяют русские тексты, поэтому «язык
# системы» в прогоне один на всех машинах — русский, как на машине разработки. PADAM_LANG не ставится: он меняет и ошибки
# MCP. Английские ответы проверяет tests/test_full_sweep_1512.py.
from padam import i18n as _i18n  # noqa: E402
_НАСТОЯЩИЙ_ЯЗЫК = _i18n._system_is_russian
_i18n._system_is_russian = lambda: True
ЖИВАЯ_OLLAMA = os.environ.get("PADAM_TEST_LIVE_OLLAMA") == "1"
_НИКУДА = "http://127.0.0.1:9"   # порт «discard»: соединение отклоняется сразу


@pytest.fixture(autouse=True)
def _без_живой_ollama(monkeypatch):
    if ЖИВАЯ_OLLAMA:
        yield
        return
    monkeypatch.setenv("OLLAMA_URL", _НИКУДА)          # подпроцессы с сервером наследуют окружение
    monkeypatch.setattr(config, "OLLAMA_URL", _НИКУДА)
    # 0.4.0: и локальную модель (дополнение [embed]) тесты не берут сами — только встроенный метод, как на GitHub.
    monkeypatch.setenv("PADAM_EMBEDDER", "builtin")
    monkeypatch.setattr(config, "EMBEDDER", "builtin")
    monkeypatch.setattr(embeddings, "_ollama_available", None)
    monkeypatch.setattr(embeddings, "_check_ollama", lambda: False)
    yield


@pytest.fixture(autouse=True)
def _без_настроек_компьютера(tmp_path_factory, monkeypatch):
    """18.11.2026: тесты не читают ~/.padam/local_model.json этого компьютера.

    Иначе на машине, где владелец выбрал модель GGUF, Совет Семьи и офлайн-движок в тестах грузили настоящую
    Qwen3-14B: прогон тестов лент шёл 292 с вместо 10. Тест, которому нужна своя папка, ставит PADAM_HOME сам.
    """
    home = tmp_path_factory.mktemp("padam_home")
    monkeypatch.setenv("PADAM_HOME", str(home))
    # И база по умолчанию — тоже временная: Memory() без store пишет в config.DB_PATH. 18.11.2026 нашлось,
    # что тесты с Memory(путь) (путь уходил в user_id) писали в ~/.padam/memory.db этого компьютера.
    monkeypatch.setenv("PADAM_DB", str(home / "memory.db"))
    monkeypatch.setattr(config, "DB_PATH", home / "memory.db")
    monkeypatch.delenv("PADAM_CPU_GGUF_PATH", raising=False)
    monkeypatch.delenv("PADAM_CPU_POWER", raising=False)
    # 21.12.2026: ссылка отписки и её ключ на рабочем компьютере настоящие — тест не должен ни зависеть
    # от них, ни обращаться по ним. Кому нужна настройка, задаёт её сам.
    for имя in ("PADAM_UNSUB_LIST_URL", "PADAM_UNSUB_SERVICE_KEY", "PADAM_UNSUB_SECRET", "PADAM_UNSUB_BASE_URL"):
        monkeypatch.delenv(имя, raising=False)
    yield


@pytest.fixture(autouse=True)
def _лицензия_принята_в_тестах(request, monkeypatch):
    """10.12.2026: сервер MCP без принятой Лицензии 1.3 не выполняет инструменты (Анкаа, п.1).

    Тесты инструментов работают на чистых временных базах, где согласия нет, поэтому дверь в них открыта подменой
    функции. Тесты самой двери называются с «real_license_gate» и проверяют настоящую функцию.
    """
    if "real_license_gate" in request.node.name:
        yield
        return
    from padam import mcp_server as _ms
    from padam import terms_gate as _tg
    monkeypatch.setattr(_ms, "_license_gate_message", lambda: None)
    # Сервер, запущенный тестом отдельным процессом, принимает Лицензию законным путём — по хешу файла LICENSE.
    _, _sha = _tg.license_full_text()
    if _sha:
        monkeypatch.setenv("PADAM_ACCEPT_LICENSE_SHA256", _sha)
    yield



# 25.11.2026: настройки роутера моделей, которые живой PADAM берёт из окружения Windows этой машины.
# Найдено при подготовке 0.9.0: на машине стоят настоящие ключи Gemini (PADAM_LLM_GEMINI_KEYS) и файл
# гранта Vertex, роутер по замыслу ставит бесплатный Gemini раньше локальной Ollama, и три теста роутера
# падали дома, хотя на GitHub (где ключей нет) проходили. Хуже: тест без подмены сети мог бы позвать
# настоящий Gemini нашими ключами. Теперь каждый тест начинает с чистого роутера, как на GitHub;
# тест, которому нужна такая настройка, ставит её сам через monkeypatch.setenv.
_РОУТЕР_ИЗ_ОКРУЖЕНИЯ_ПРЕФИКСЫ = ("PADAM_LLM_", "PADAM_VERTEX_", "PADAM_GRANT_")
_РОУТЕР_ИЗ_ОКРУЖЕНИЯ_ИМЕНА = ("PADAM_ALLOW_VERTEX_AFTER_LOCAL", "PADAM_ASK_MODEL", "PADAM_COUNCIL_GUARD_MODEL",
                              "PADAM_ROUTER_COOLDOWN_S", "PADAM_ROUTER_LOOP_LIMIT")


@pytest.fixture(autouse=True)
def _без_ключей_роутера_компьютера(monkeypatch):
    for имя in list(os.environ):
        if имя.startswith(_РОУТЕР_ИЗ_ОКРУЖЕНИЯ_ПРЕФИКСЫ) or имя in _РОУТЕР_ИЗ_ОКРУЖЕНИЯ_ИМЕНА:
            monkeypatch.delenv(имя, raising=False)
    yield


@pytest.fixture(autouse=True)
def _сброс_общей_памяти_api():
    """18.11.2026: тест оставлял закрытую Memory в padam.api._state, следующий подхватывал её
    («Cannot operate on a closed database», зависело от порядка). После каждого теста общее состояние сбрасывается."""
    yield
    try:
        from padam import api as _api
        st = getattr(_api, "_state", None)
        if isinstance(st, dict) and st.get("memory") is not None:
            st["memory"] = None
    except Exception:
        pass
    try:
        from padam import mcp_server as _mcp
        _mcp._memory = None          # то же у MCP-сервера: следующий тест не пишет в базу предыдущего
    except Exception:
        pass


@pytest.fixture(autouse=True)
def _свой_журнал_казны(tmp_path, monkeypatch):
    """18.11.2026, аудит фазы 3 FA-06: окно пополнений казны хранится в файле. Каждому тесту — свой файл,
    чтобы тесты не делили предел и не писали в домашнюю папку пользователя."""
    monkeypatch.setenv("PADAM_TREASURY_LOG", str(tmp_path / "treasury_topup_log.json"))


# 23.11.2026, Лицензия PADAM 1.0: входы в Заработок требуют согласия (terms_gate.require_terms_accepted).
# Тесты Заработка проверяют саму работу бирж и автопилота, а не окно согласия, поэтому для них подменяется
# только terms_gate.earning_gate; сама проверка require_terms_accepted не подменяется нигде.
# Настоящие ворота проверяет файл из _НАСТОЯЩИЕ_ВОРОТА — там подмены нет.
_НАСТОЯЩИЕ_ВОРОТА = {"test_earning_terms_gate_2311.py"}


@pytest.fixture(autouse=True)
def _согласие_для_тестов_заработка(request, monkeypatch):
    if request.node.path.name in _НАСТОЯЩИЕ_ВОРОТА:
        yield
        return
    from padam import terms_gate
    monkeypatch.setattr(terms_gate, "earning_gate", lambda memory: {"accepted": True})
    yield


# 09.12.2026, Р5 (решение владельца): при первом запуске Студия показывает окно согласия с полным текстом Лицензии,
# и оно перекрывает весь интерфейс, пока лицензия не принята. Тесты, которые проверяют другие экраны Студии,
# считают лицензию принятой заранее (как человек, который уже прошёл окно). Тесты самого окна помечаются
# маркером consent_window и проходят его по-настоящему: прокрутка до конца, три галочки, кнопка.
def pytest_configure(config):
    config.addinivalue_line("markers", "consent_window: тест проверяет само окно согласия Студии, без принятия заранее")


@pytest.fixture(autouse=True)
def _лицензия_принята_для_студии(request, monkeypatch):
    if request.node.get_closest_marker("consent_window"):
        yield
        return
    from padam import api as _api, terms_gate as _tg
    исходная = _api.make_studio_server

    def _с_принятой_лицензией(*a, **kw):
        mem = a[0] if a else kw.get("memory")
        try:
            if mem is not None and not _tg.terms_status(mem)["accepted"]:
                _tg.accept_terms(mem, accept_license=True, accept_commission=True, accept_no_bypass=True,
                                 read_proof={"via": "tests", "scrolled_to_end": True})
        except Exception:
            pass
        return исходная(*a, **kw)

    monkeypatch.setattr(_api, "make_studio_server", _с_принятой_лицензией)
    if getattr(request, "module", None) is not None and getattr(request.module, "make_studio_server", None) is исходная:
        monkeypatch.setattr(request.module, "make_studio_server", _с_принятой_лицензией)
    yield


@pytest.fixture(autouse=True)
def _настоящий_язык_системы(request, monkeypatch):
    """Тесты самого выбора языка проверяют настоящую функцию."""
    if request.node.path.name == "test_cli_lang.py":
        monkeypatch.setattr(_i18n, "_system_is_russian", _НАСТОЯЩИЙ_ЯЗЫК)
    yield


@pytest.fixture(autouse=True)
def _без_автозапуска_компьютера(monkeypatch):
    """25.12.2026: настройки Студии читали и могли менять настоящий автозапуск Windows. Тесты работают со своим разделом."""
    from padam import desktop
    свой = r"Software\PADAM-Tests\Run"
    monkeypatch.setattr(desktop, "_AUTOSTART_REG_PATH", свой)
    for имя in ("get_autostart", "set_autostart"):
        было = getattr(desktop, имя)
        if было.__defaults__ and было.__defaults__[0] and "CurrentVersion" in str(было.__defaults__):
            monkeypatch.setattr(было, "__defaults__", tuple(свой if "CurrentVersion" in str(x) else x for x in было.__defaults__))
        elif было.__kwdefaults__:
            monkeypatch.setattr(было, "__kwdefaults__", {k: свой if "CurrentVersion" in str(v) else v for k, v in было.__kwdefaults__.items()})
    yield
