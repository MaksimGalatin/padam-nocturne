# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Командная строка PADAM.

    padam remember "текст"        запомнить
    padam recall "запрос"         вспомнить
    padam log "текст"             записать в буфер (без консолидации)
    padam sleep                   запустить цикл консолидации
    padam stats                   состояние памяти
    padam timeline <id>           история версий записи
    padam forget <id>             отозвать запись
    padam review                  что агент хотел записать и ждёт решения владельца
    padam approve <id>            принять такую запись
    padam reject <id>             отклонить такую запись
    padam restore <id>            вернуть запись из архива
    padam reindex                 пересчитать векторы после смены модели
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sqlite3
import sys
import threading
import zipfile
from pathlib import Path

from . import atomic_file
from . import config
from .i18n import lang as язык, t
from .memory import Memory
from .nocturne import Nocturne
from .i18n import t as _msg

# Цвет только в окне терминала: в файле и конвейере коды цвета мешали (24.12.2026). NO_COLOR — общепринятый выключатель.
GREEN, RED, DIM, RESET = (("\033[32m", "\033[31m", "\033[2m", "\033[0m")
                          if sys.stdout is not None and sys.stdout.isatty() and not os.environ.get("NO_COLOR") else ("", "", "", ""))

DOC_EN = """PADAM command line.

    padam remember "text"         store a memory
    padam recall "query"          recall
    padam log "text"              add to the episode buffer (no consolidation)
    padam sleep                   run the NOCTURNE consolidation cycle
    padam stats                   memory state
    padam timeline <id>           version history of a record
    padam forget <id>             revoke a record
    padam review                  what an agent tried to store and now waits for the owner
    padam approve <id>            accept such a record
    padam reject <id>             reject such a record
    padam restore <id>            bring a record back from the archive
    padam reindex                 recompute vectors after changing the embedding model

Language: English or Russian by system language; force with PADAM_LANG=en|ru.
"""

# Заметки и проверки цикла сна приходят из ядра по-русски — для английского вывода переводим здесь.
_NOTES_EN = {"буфер пуст": "episode buffer is empty", "нечего выбрать": "nothing to sample",
             "нечего консолидировать": "nothing to consolidate"}
_CHECKS_EN = {"Доля острых эпизодов": "Share of sharp episodes",
              "Разнообразие по типам": "Diversity across kinds",
              "Переигранных > 5 раз": "Replayed more than 5 times"}


def cmd_remember(m: Memory, a) -> int:
    # 0.9.6 (внешний тест BJ Beyond, 12.12.2026): агент с доступом к оболочке мог вызвать этот CLI с --agent и
    # получить доверие владельца, а PADAM_STRICT=1 его не останавливал. Теперь запись с идентификатором агента
    # и любая запись под PADAM_STRICT=1 идёт через ту же очередь проверки, что MCP и API.
    agent = getattr(a, "agent", None)
    via_agent = bool(agent)
    outcome, mid = m.remember(a.text, kind=a.kind, importance=a.importance,
                              scope=a.scope, agent_id=agent,
                              origin="agent" if via_agent else "user",
                              guarded=via_agent or config.STRICT)
    labels = {
        "created": t("запомнено", "remembered"),
        "duplicate": t("уже известно, уверенность повышена", "already known; confidence raised"),
        "merged": t("уточнено, прежняя версия сохранена в истории",
                    "refined; the previous version is kept in history"),
        "superseded": t("заменено, прежняя версия сохранена в истории",
                        "replaced; the previous version is kept in history"),
        "coexists": t("добавлено рядом с прежним", "stored alongside a similar record"),
        "quarantined": t("ждёт проверки: padam review", "waiting for review: padam review"),
    }
    print(f"{GREEN}{labels.get(outcome, outcome)}{RESET}")
    print(f"{DIM}id: {mid}{RESET}")
    return 0


def cmd_recall(m: Memory, a) -> int:
    found = m.recall(a.query, scope=a.scope, kind=a.kind, limit=a.limit,
                     agent_id=getattr(a, "agent", None))
    if not found:
        print(t("Ничего не найдено.", "Nothing found."))
        return 0
    for r in found:
        print(f"{GREEN}{r.score:.3f}{RESET}  [{r.kind}]  {r.content}")
        if a.explain:
            print(f"        {DIM}{r.explain()}{RESET}")
            print(f"        {DIM}id: {r.id}{RESET}")
    return 0


def cmd_log(m: Memory, a) -> int:
    eid = m.log(a.text, priority=a.priority, scope=a.scope)
    print(f"{DIM}{t('в буфер', 'buffered')}: {eid}{RESET}")
    return 0


def cmd_sleep(m: Memory, a) -> int:
    report = Nocturne(m, batch_size=a.batch, dry_run=a.dry_run).run()
    if not report.get("episodes_sampled"):
        note = report.get("note", _msg("нечего консолидировать", "nothing to consolidate"))
        print(t(note, _NOTES_EN.get(note, note)))
        return 0

    print(t("\nNOCTURNE — цикл консолидации", "\nNOCTURNE — consolidation cycle"))
    print("=" * 52)
    print(t(f"Обработано эпизодов:  {report['episodes_sampled']}",
            f"Episodes processed:   {report['episodes_sampled']}"))
    print(t(f"Коррекция смещения:   beta = {report['beta']}",
            f"Bias correction:      beta = {report['beta']}"))
    print()
    ok_all = True
    for label, ok, detail in report["checks"]:
        mark = f"{GREEN}OK {RESET}" if ok else f"{RED}!!!{RESET}"
        ok_all &= ok
        label = t(label, _CHECKS_EN.get(label, label))
        detail = t(detail, detail.replace("цель", "target"))
        print(f"[{mark}] {label:26s} {detail}")
    print(t(f"\nИсходы:   {report['outcomes']}", f"\nOutcomes: {report['outcomes']}"))
    print(t(f"По типам: {report['kinds']}", f"By kind:  {report['kinds']}"))

    if not ok_all and sum(report["outcomes"].values()) < 10:
        print(t("\nДанных пока мало: оценка появится, когда накопится хотя бы десяток записей.",
                "\nThere is too little data for an assessment yet: it appears after about ten records."))
    elif not ok_all:
        print(f"\n{RED}{t('Не все проверки пройдены.', 'Not all checks passed.')}{RESET}")
        print(t("Если пробит потолок острых — снизить K_MAX в config.py.",
                "If the sharp-episode ceiling is broken, lower K_MAX in config.py."))
        print(t("Если низкое разнообразие — проверить классификатор типов:",
                "If diversity is low, check the kind classifier:"))
        print(t("скорее всего всё падает в 'fact'.", "most likely everything falls into 'fact'."))
    return 0


def cmd_stats(m: Memory, a) -> int:
    s = m.stats()
    print(t(f"База:        {s['db']}", f"Database:    {s['db']}"))
    # 0.4.2: пояснение только для встроенного метода — при model2vec прежняя строка ложно писала «встроенный».
    # Python 3.10 не допускает обратную косую внутри выражения f-строки — текст пояснения собран отдельно.
    пояснение = t('(модели нет: работает встроенный метод; по смыслу — pip install "padam-nocturne[embed]")',
                  '(no model: built-in method in use; for meaning — pip install "padam-nocturne[embed]")')
    print(t(f"Эмбеддинги:  {s['backend']}", f"Embeddings:  {s['backend']}")
          + ("" if s["backend"] != "builtin" else f"  {DIM}{пояснение}{RESET}"))
    к = s.get("record_keys") or {}
    if "passphrase_protected" in к:
        print(t(f"Ключи записей:  {'защищены паролем' if к['passphrase_protected'] else 'НЕ защищены паролем (padam protect-keys)'}"
                f", открытых: {к['plain']}",
                f"Record keys:  {'protected by a passphrase' if к['passphrase_protected'] else 'NOT protected by a passphrase (padam protect-keys)'}"
                f", in clear: {к['plain']}"))
    print()
    print(t(f"Активных записей:     {s['active']}", f"Active records:       {s['active']}"))
    print(t(f"Замещённых:           {s['superseded']}", f"Superseded:           {s['superseded']}"))
    print(t(f"Отозванных:           {s['revoked']}", f"Revoked:              {s['revoked']}"))
    print(t(f"Эпизодов в буфере:    {s['episodes_pending']}", f"Episodes in buffer:   {s['episodes_pending']}"))
    if s["quarantined"]:
        print(t(f"Ждут решения:         {s['quarantined']}  (padam review)",
                f"Waiting for review:   {s['quarantined']}  (padam review)"))
    if s["stale_vectors"]:
        print(t(f"Векторы другой модели: {s['stale_vectors']}  (padam reindex)",
                f"Stale vectors:         {s['stale_vectors']}  (padam reindex)"))
    if s["consolidation_due"]:
        print(t("Пора запустить цикл: padam sleep", "Time for a consolidation cycle: padam sleep"))
    if s["by_kind"]:
        print(t("\nПо типам:", "\nBy kind:"))
        for k, n in sorted(s["by_kind"].items(), key=lambda x: -x[1]):
            hl = config.HALF_LIFE_DAYS.get(k)
            note = (t("не затухает", "never fades") if hl is None
                    else t(f"полураспад {hl} дн.", f"half-life {hl} days"))
            print(f"  {k:12s} {n:4d}   {DIM}{note}{RESET}")
    return 0


def _not_found() -> None:
    print(t("Запись не найдена.", "Record not found."))


def cmd_timeline(m: Memory, a) -> int:
    chain = m.timeline(a.id)
    if not chain:
        _not_found()
        return 1
    for i, row in enumerate(chain):
        arrow = "" if i == 0 else "  ↓\n"
        state = "" if row["status"] == "active" else f" [{row['status']}]"
        if row.get("via") == "correction":  # 0.9.0: правка явной связью видна и в CLI
            state += (f" [correction of {row['correction_of'][:8]}]" if row.get("correction_of")
                      else f" [corrected by {row['corrected_by'][:8]}]" if row.get("corrected_by") else " [correction]")
        print(f"{arrow}{row['created_at'][:19]}{state}")
        print(f"  {row['content'] or t('(содержание затёрто)', '(content wiped by revoke)')}")
    return 0


def cmd_export(m: Memory, a) -> int:
    import json
    payload = m.export(include_superseded=not a.active_only, scope=a.scope)
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    if a.out:
        врем = f"{a.out}.{os.getpid()}.tmp"        # прежний файл цел, пока новый не записан до конца
        with open(врем, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(врем, a.out)
        c = payload["counts"]
        print(t(f"{GREEN}Выгружено{RESET} в {a.out}: записей {c['memory']}, сессий {c['sessions']}",
                f"{GREEN}Exported{RESET} to {a.out}: {c['memory']} records, {c['sessions']} sessions"))
        print(t("  переписки агентов и журнал действий сюда не входят: полная копия — `padam backup`",
                "  agent chats and the action log are not included: `padam backup` makes a full copy"))
    else:
        print(text)
    return 0


def cmd_import(m: Memory, a) -> int:
    import json
    fmt = getattr(a, "format", "padam") or "padam"
    if fmt != "padam":
        res = m.import_external(a.file, fmt=fmt, scope=getattr(a, "scope", "global") or "global")
        print(t(
            f"{GREEN}Импортировано из внешнего источника ({res['format']}):{RESET} {res['imported']} "
            f"(исходы: {res['outcomes']}, ждут проверки в padam review)",
            f"{GREEN}Imported from external source ({res['format']}):{RESET} {res['imported']} "
            f"(outcomes: {res['outcomes']}, waiting for review in padam review)",
        ))
        return 0
    with open(a.file, encoding="utf-8") as f:
        payload = json.load(f)
    if not isinstance(payload, dict):
        raise ValueError(t("это не выгрузка PADAM", "this is not a PADAM export"))
    # Забытая запись остаётся в базе пустой строкой: вернуть её — значит заменить эту строку.
    n = m.import_(payload, overwrite=a.overwrite or bool(getattr(a, "restore_forgotten", False)),
                  restore_forgotten=bool(getattr(a, "restore_forgotten", False)))
    print(f"{GREEN}{t('Загружено записей', 'Records imported')}: {n}{RESET}")
    return 0


def cmd_export_md(m: Memory, a) -> int:
    """Б20: выгрузить только действующие записи в папку Markdown / Obsidian."""
    res = m.export_markdown(a.dir, scope=a.scope)
    print(t(
        f"{GREEN}Выгружено в Markdown / Obsidian:{RESET} {res['dir']} (действующих записей: {res['exported']})",
        f"{GREEN}Exported to Markdown / Obsidian:{RESET} {res['dir']} (active records: {res['exported']})",
    ))
    return 0


def cmd_import_ext(m: Memory, a) -> int:
    """Б8: импорт внешней памяти (ChatGPT, Claude, Markdown/Obsidian, mem0) с origin=external."""
    res = m.import_external(a.source, fmt=a.format, scope=a.scope)
    print(t(
        f"{GREEN}Импортировано ({res['format']}, origin=external):{RESET} {res['imported']} "
        f"(исходы: {res['outcomes']})",
        f"{GREEN}Imported ({res['format']}, origin=external):{RESET} {res['imported']} "
        f"(outcomes: {res['outcomes']})",
    ))
    return 0



def _maybe_star_hint(m: Memory, trigger: str) -> None:
    """Тихая разовая подсказка со ссылкой на GitHub Star (макс. 1 раз на trigger, не более 2 раз за жизнь установки)."""
    if os.environ.get("PADAM_NO_HINTS") == "1" or os.environ.get("PYTEST_CURRENT_TEST"):
        return
    if not sys.stdout.isatty():
        return
    try:
        from pathlib import Path
        state_path = Path(m.store.path).parent / ".padam_star_hints.json"
        data = json.loads(state_path.read_text(encoding="utf-8")) if state_path.is_file() else {}
        shown = data.get("shown", [])
        if trigger in shown or len(shown) >= 2:
            return
        shown.append(trigger)
        data["shown"] = shown
        state_path.write_text(json.dumps(data), encoding="utf-8")
        if trigger in ("confirm", "refute"):
            print(t(
                f"{DIM}✔ Решение записано в цепочку версий — агент не сможет его переписать. Открытый код: ⭐ https://github.com/MaksimGalatin/padam-nocturne{RESET}",
                f"{DIM}✔ Decision recorded in the version chain — no agent can rewrite it. Source code: ⭐ https://github.com/MaksimGalatin/padam-nocturne{RESET}",
            ))
    except Exception:
        pass


def cmd_confirm(m: Memory, a) -> int:
    if m.confirm(a.id):
        print(t(f"{GREEN}Подтверждено.{RESET} Свежесть обновлена, уверенность выше.",
                f"{GREEN}Confirmed.{RESET} Freshness renewed, confidence raised."))
        _maybe_star_hint(m, "confirm")
        return 0
    _not_found()
    return 1


def cmd_refute(m: Memory, a) -> int:
    if not m.refute(a.id, drop=a.drop):
        _not_found()
        return 1
    print(t(f"{GREEN}Уверенность снижена.{RESET} Свежесть не обновлялась.",
            f"{GREEN}Confidence lowered.{RESET} Freshness not renewed."))
    _maybe_star_hint(m, "refute")
    return 0


def cmd_review(m: Memory, a) -> int:
    записи = m.quarantined()
    if not записи:
        print(t("На проверке ничего нет.", "Nothing is waiting for review."))
        return 0
    for з in записи:
        print(f"{GREEN}{з['id']}{RESET}  [{з['kind']}]  {з['content']}")
        print(f"  {DIM}{t('откуда', 'origin')}: {з['origin']};  {t('причина', 'reason')}: {з['quarantine_reason']};"
              f"  {з['created_at'][:19]}{RESET}")
    print(t("\npadam approve <id>  принять;  padam reject <id>  отклонить",
            "\npadam approve <id>  accept;  padam reject <id>  reject"))
    return 0


def cmd_viewer(m: Memory, a) -> int:
    """Память в браузере: временная шкала, «забыть», решения по записям агента, память на дату."""
    from . import api
    srv, ссылка = api.make_viewer_server(m, port=a.port)
    # flush: при запуске из другой программы вывод идёт в трубу и без него ссылка не видна до остановки.
    print(t("Память в браузере (только этот компьютер). Ссылка действует, пока команда работает:",
            "Memory in the browser (this computer only). The link works while this command runs:"), flush=True)
    print(f"  {ссылка}", flush=True)
    print(t("Ссылку никому не пересылайте: в ней ключ к вашей памяти. Остановить — Ctrl+C.",
            "Do not share the link: it carries the key to your memory. Stop with Ctrl+C."), flush=True)
    if not a.no_open:
        import webbrowser
        webbrowser.open(ссылка)
    from . import guard_runtime
    from ._say import say
    guard_runtime.start(m, "viewer", say=lambda line: say(line, to="stdout"))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


def cmd_studio(m: Memory, a) -> int:
    """PADAM Studio: полное приложение управления памятью в браузере (10 экранов, 4 языка, 2 темы)."""
    from . import api
    srv, ссылка = api.make_studio_server(m, port=a.port)
    print(t("PADAM Studio в браузере (только этот компьютер). Ссылка действует, пока команда работает:",
            "PADAM Studio in the browser (this computer only). The link works while this command runs:"), flush=True)
    print(f"  {ссылка}", flush=True)
    print(t("Ссылку никому не пересылайте: в ней одноразовый ключ к вашей памяти. Остановить — Ctrl+C.",
            "Do not share the link: it carries a one-time key to your memory. Stop with Ctrl+C."), flush=True)
    if not a.no_open:
        import webbrowser
        webbrowser.open(ссылка)
    from . import guard_runtime
    from ._say import say
    guard_runtime.start(m, "studio", say=lambda line: say(line, to="stdout"))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


def cmd_demo(_m: Memory | None, a) -> int:
    """Б17: создать отдельную демонстрационную базу памяти (не трогая основную) и по желанию открыть Studio."""
    from . import demo
    target = a.out or a.db or str(demo.default_demo_path())
    try:
        demo_mem, summary = demo.build_demo_memory(
            db_path=target,
            user_id=a.user if a.user != "default" else "demo_architect",
        )
    except FileExistsError as exc:
        print(exc, file=sys.stderr)
        return 2
    try:
        st = summary["stats"]
        print(t(f"{GREEN}Демонстрационная память создана:{RESET} {summary['db']}  (пользователь: {summary['user']})",
                f"{GREEN}Demo memory created:{RESET} {summary['db']}  (user: {summary['user']})"))
        print(t(f"  Действующих: {st['active']} · На проверке: {st['quarantined']} · "
                f"Прежних версий: {st['superseded']} · Забытых с квитанцией: {st['revoked']}",
                f"  Active: {st['active']} · Waiting review: {st['quarantined']} · "
                f"Superseded: {st['superseded']} · Forgotten with receipt: {st['revoked']}"))
        print(t(f"  Открыть в Studio: padam --db \"{summary['db']}\" --user {summary['user']} studio",
                f"  Open in Studio: padam --db \"{summary['db']}\" --user {summary['user']} studio"))
        if a.studio:
            return cmd_studio(demo_mem, a)
        return 0
    finally:
        demo_mem.close()


def cmd_approve(m: Memory, a) -> int:
    if m.approve(a.id):
        print(t(f"{GREEN}Принято.{RESET} Запись действует.", f"{GREEN}Approved.{RESET} The record is active."))
        return 0
    _not_found()
    return 1


def cmd_reject(m: Memory, a) -> int:
    if m.reject(a.id):
        print(t(f"{GREEN}Отклонено.{RESET} В поиск не попадёт, в истории осталось.",
                f"{GREEN}Rejected.{RESET} It stays out of search and remains in history."))
        return 0
    _not_found()
    return 1


def cmd_restore(m: Memory, a) -> int:
    if m.restore(a.id):
        print(t(f"{GREEN}Возвращено из архива.{RESET}", f"{GREEN}Restored from the archive.{RESET}"))
        return 0
    _not_found()
    return 1


def cmd_reindex(m: Memory, a) -> int:
    print(json.dumps(m.reindex(limit=a.limit), ensure_ascii=False))
    return 0


def cmd_profile(m: Memory, a) -> int:
    """Б9: сводка профиля человека (только подписанные владельцем identity и preference)."""
    prof = m.profile(scope=a.scope)
    if a.json:
        print(json.dumps(prof, ensure_ascii=False, indent=2))
    else:
        print(prof["summary"])
    return 0


def cmd_cube(m, a) -> int:
    """ТОП-10 v2 Пункт 9: экспорт/импорт подписанных пакетов MemCube."""
    from pathlib import Path
    from . import memcube
    sub_cmd = getattr(a, "cube_cmd", "export")
    if sub_cmd == "export":
        rpub = None
        if getattr(a, "recipient_pub", None):
            rp = Path(a.recipient_pub)
            rpub = rp.read_text(encoding="utf-8") if rp.exists() else a.recipient_pub
        cube = memcube.export_memcube(m, scope=a.scope, passphrase=a.passphrase, recipient_pub=rpub, ttl_seconds=a.ttl)
        Path(a.out).write_text(json.dumps(cube, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps({"exported": a.out, "author_pub_hex": (cube.get("header") or {}).get("author_pub_hex"), "cipher": (cube.get("header") or {}).get("cipher")}, ensure_ascii=False))
        return 0
    if sub_cmd == "import":
        raw_cube = Path(a.file).read_text(encoding="utf-8")
        trusted = {x.strip() for x in a.trust_author.split(",") if x.strip()} if a.trust_author else set()
        rident = None
        if getattr(a, "recipient_key", False):
            from . import pqc_sync
            rident = pqc_sync.ensure_local_identity(m)
        res = memcube.import_memcube(m, raw_cube, passphrase=a.passphrase, recipient_identity=rident, trusted_authors=trusted, target_scope=a.scope)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    return 1


def cmd_skills(m, a) -> int:
    """ТОП-10 v2 Пункт 5: экспорт одобренных процедур (kind='procedure') в SKILL.md / CLAUDE.md."""
    from . import procedural
    if getattr(a, "skills_cmd", "export") == "export":
        md = procedural.export_skill_markdown(m, scope=a.scope, fmt=a.format)
        if a.out:
            from pathlib import Path
            Path(a.out).write_text(md, encoding="utf-8")
            print(json.dumps({"exported_to": a.out, "format": a.format}, ensure_ascii=False))
        else:
            print(md, end="")
        return 0
    return 1


def cmd_sync_obsidian(m, a) -> int:
    """ТОП-10 v2 Пункт 3: двусторонняя синхронизация с Obsidian/Markdown."""
    from pathlib import Path
    from . import obsidian_sync
    if getattr(a, "watch", False):
        # 14.12.2026: живая синхронизация — сверка при каждом изменении папки или памяти, пока не нажат Ctrl+C.
        print(t(f"Слежу за {a.vault_dir} (раз в {a.interval:g} с). Остановить — Ctrl+C.",
                f"Watching {a.vault_dir} (every {a.interval:g} s). Stop with Ctrl+C."), flush=True)

        def показать(res):
            if any(res.get(k) for k in ("exported", "imported", "updated", "conflicts")):
                print(json.dumps({k: res.get(k) for k in ("exported", "imported", "updated", "conflicts",
                                                          "pending_delete_confirmation")}, ensure_ascii=False), flush=True)
        totals = obsidian_sync.watch_obsidian(m, Path(a.vault_dir), interval=a.interval, on_sync=показать,
                                              scope=a.scope, direction=a.direction, trusted_owner=bool(a.owner),
                                              force=True)
        print(json.dumps(totals, ensure_ascii=False, indent=2))
        return 0
    res = obsidian_sync.sync_obsidian(
        m,
        Path(a.vault_dir),
        scope=a.scope,
        direction=a.direction,
        trusted_owner=bool(a.owner),
        force=True,                     # человек сам набрал команду с папкой; переключатель нужен только серверу MCP
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def cmd_ingest(m, a) -> int:
    """14.12.2026: память по документам — PDF, DOCX, HTML, Markdown, текст и код; каждый кусок через детектор."""
    from . import doc_ingest
    if not Path(a.path).expanduser().exists():
        print(t(f"Нет такого файла или папки: {a.path}", f"No such file or folder: {a.path}"), file=sys.stderr)
        return 2
    rep = doc_ingest.ingest(m, a.path, collection=a.collection, max_file_mb=a.max_file_mb,
                            dry_run=bool(a.dry_run), prune=bool(a.prune), hold_all=bool(a.hold_all))
    if a.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0
    print(t(f"Коллекция {rep['collection']} (область {rep['scope']}): файлов {rep['files_seen']}, "
            f"записано {rep['files_ingested']}, без изменений {rep['files_unchanged']}, пропущено {len(rep['files_skipped'])}.",
            f"Collection {rep['collection']} (scope {rep['scope']}): {rep['files_seen']} files, "
            f"{rep['files_ingested']} ingested, {rep['files_unchanged']} unchanged, {len(rep['files_skipped'])} skipped."))
    print(t(f"Кусков в памяти: {rep['chunks_written']}, задержано на проверку: {rep['chunks_held']}, "
            f"затёрто устаревших: {rep['chunks_revoked']}, скрытых фрагментов: {rep['hidden_spans']} "
            f"(из них приказов: {rep['hidden_instructions']}), секретов замаскировано: {rep['secrets_masked']}.",
            f"Chunks stored: {rep['chunks_written']}, held for review: {rep['chunks_held']}, "
            f"outdated erased: {rep['chunks_revoked']}, hidden spans: {rep['hidden_spans']} "
            f"(instructions among them: {rep['hidden_instructions']}), secrets masked: {rep['secrets_masked']}."))
    for path, why in list(rep["files_skipped"].items())[:10]:
        print(t(f"  не прочитан {path}: {why}", f"  not read {path}: {why}"))
    if len(rep["files_skipped"]) > 10:
        print(t(f"  и ещё {len(rep['files_skipped']) - 10}; полный список: --json", f"  and {len(rep['files_skipped']) - 10} more; full list: --json"))
    if rep["unsupported"]:
        виды = ", ".join(f"{k} — {n}" for k, n in sorted(rep["unsupported"].items(), key=lambda x: -x[1])[:10])
        print(t(f"⚠ Не прочитаны файлы неподдерживаемых видов: {виды}. Читаются PDF, DOCX, HTML, Markdown, текст и код.",
                f"⚠ Files of unsupported types were not read: {виды}. Supported: PDF, DOCX, HTML, Markdown, text and code."))
    for path, notes in list(rep.get("warnings", {}).items())[:20]:
        print(f"⚠ {path}: " + "; ".join(notes))
    if rep["missing_files"]:
        print(t(f"Пропали из папки: {len(rep['missing_files'])} (их куски не тронуты; --prune затрёт).",
                f"Missing from the folder: {len(rep['missing_files'])} (their chunks kept; --prune erases them)."))
    if rep["held"]:
        print(t("Ждут вашего решения: padam review", "Waiting for your decision: padam review"))
    print(t(f'Поиск: padam recall "вопрос" --scope {rep["scope"]}', f'Search: padam recall "question" --scope {rep["scope"]}'))
    return 0


def _invoice_key() -> bytes:
    import os
    k = os.environ.get("PADAM_INVOICE_KEY", "")
    if len(k) < 16:
        from . import signer_service
        if signer_service.is_set_up():      # ключ счетов лежит в хранилище Guard: переменная окружения не нужна
            return signer_service._open_vault()["invoice_key"]
        raise SystemExit(t("Задайте PADAM_INVOICE_KEY (не короче 16 знаков): им владелец подписывает инвойсы.",
                           "Set PADAM_INVOICE_KEY (16+ characters): the owner signs invoices with it."))
    return k.encode()


def _open_owner_tty():
    """16.12.2026 (аудит Анкаа, PG-3): терминал владельца, а не stdin — ответ из трубы (`echo y | padam …`) сюда не
    попадает, а процесс без управляющего терминала (агент, служба, cron) его не откроет вовсе."""
    if os.name == "nt":
        return open("CONIN$", "r", encoding="utf-8"), open("CONOUT$", "w", encoding="utf-8")
    flags = getattr(os, "O_NOCTTY", 0)
    rd = os.fdopen(os.open("/dev/tty", os.O_RDONLY | flags), "r", encoding="utf-8")
    try:
        wr = os.fdopen(os.open("/dev/tty", os.O_WRONLY | flags), "w", encoding="utf-8")
    except OSError:
        rd.close()
        raise
    return rd, wr


_OWNER_WAIT_S = 180


def _owner_tty_confirm(lines: list[str], token: str) -> bool:
    """Подтверждение владельца на терминале: показать, что именно подписывается, и попросить набрать `token` (сумму).

    Флага, который обходит вопрос, нет намеренно: флаг передаст и агент. Это защищает от процесса без терминала, но не
    от агента, который сам заводит псевдотерминал, — настоящая граница в том, что ключей нет в окружении агента."""
    import hmac as _hmac
    try:
        rd, wr = _open_owner_tty()
    except OSError:
        return False
    waiting = None
    try:
        wr.write("\n".join(lines) + "\n" + t(f"Наберите {token}, чтобы подтвердить (всё остальное — отказ): ",
                                               f"Type {token} to confirm (anything else refuses): "))
        wr.flush()
        # У службы и планировщика терминал бывает, а человека за ним нет: через три минуты тишины это отказ, а не вечное ожидание.
        got: list[str] = []

        def listen() -> None:
            try:
                got.append(rd.readline().strip())
            except (OSError, ValueError):
                pass
        waiting = threading.Thread(target=listen, daemon=True)
        waiting.start()
        waiting.join(_OWNER_WAIT_S)
        if not got:
            print(t("Ответа нет, действие отменено.", "No answer, nothing was done."), file=sys.stderr)
            return False
        answer = got[0]
    except OSError:
        return False
    finally:
        if not (waiting and waiting.is_alive()):      # занятый чтением терминал закрывать нельзя: закрытие тоже ждёт
            rd.close()
            if wr is not rd:
                wr.close()
    return _hmac.compare_digest(answer.encode(), token.encode())


def _no_owner_tty() -> int:
    print(json.dumps({"code": "owner_confirmation", "reason": t(
        "владелец не подтвердил на терминале (/dev/tty): ничего не сделано",
        "not confirmed by the owner at a terminal (/dev/tty): nothing was done")}, ensure_ascii=False))
    return 2


def _owner_tty_say(lines: list[str]) -> bool:
    """Показать владельцу то, чего не должно быть в выводе программы (ключ восстановления): только на терминал."""
    try:
        rd, wr = _open_owner_tty()
    except OSError:
        return False
    try:
        wr.write("\n".join(lines) + "\n")
        wr.flush()
        return True
    except OSError:
        return False
    finally:
        rd.close()
        if wr is not rd:
            wr.close()


def cmd_guard(m: Memory, a) -> int:
    """23.12.2026: Guard — состояние, проверка, выключатель и служба подписи. Выключить может только владелец."""
    from . import guard_runtime as _gr, payment_gate, settings_store, signer_service
    act = a.guard_cmd or "status"
    out = lambda d: print(json.dumps(d, ensure_ascii=False, indent=2))  # noqa: E731
    if act == "status":
        st = _gr.status(m)
        if a.json:
            out(st)
            return 0
        print(("🛡️ " + t("Guard включён", "Guard is ON")) if st["on"] else ("⚠️ " + t("Guard ВЫКЛЮЧЕН", "Guard is OFF")))
        lt = st["last_test"]
        print("  " + (t(f"последняя самопроверка: {lt['passed']} из {lt['total']}, {lt['at']}",
                        f"last self-test: {lt['passed']} of {lt['total']}, {lt['at']}") if lt
                      else t("самопроверки ещё не было: padam guard test", "no self-test yet: padam guard test")))
        w = st["week"]
        print("  " + t(f"за 7 дней проверено {w['checked']}, остановлено {w['blocked']}; ждут решения: {st['waiting_for_owner']}",
                       f"last 7 days: {w['checked']} checked, {w['blocked']} stopped; waiting for you: {st['waiting_for_owner']}"))
        print("  " + t("платежи: ", "payments: ") + str(st["payments"]["detail"]))
        return 0
    if act == "test":
        rep = _gr.run_test(m, where="cli")
        if a.json:
            out(rep)
        else:
            for c in rep["checks"]:
                print(("  ok    " if c["ok"] else "  FAIL  ") + c["name"])
            print(t(f"Пройдено {rep['passed']} из {rep['total']} за {rep['elapsed_ms']} мс",
                    f"Passed {rep['passed']} of {rep['total']} in {rep['elapsed_ms']} ms"))
        return 0 if rep["ok"] else 1
    if act == "on":
        settings_store.save(m, {"guard": True}, actor="cli")
        print(t("Guard включён.", "Guard is on."))
        return 0
    if act == "off":
        if settings_store.guard_state({"guard": "0"})[0]:
            print(t("Guard включён переменной окружения или строгим режимом — выключите его там.",
                    "Guard is held on by an environment variable or the strict mode: turn it off there."), file=sys.stderr)
            return 2
        if not _owner_tty_confirm([t("Выключить Guard: письма, заявки и публикации агентов перестанут проверяться.",
                                     "Turn Guard off: the agents' letters, bids and posts will no longer be checked.")], "OFF"):
            return _no_owner_tty()
        settings_store.save(m, {"guard": False}, actor="cli")
        print(t("Guard выключен. Включить: padam guard on", "Guard is off. Turn on: padam guard on"))
        return 0
    if act == "queue":
        from . import agentic_shield as _ash
        rows = _ash.list_outbound_queue(m, status="pending_approval", limit=50)
        if a.json:
            out(rows)
        elif not rows:
            print(t("Ничего не ждёт вашего решения.", "Nothing is waiting for you."))
        for r in rows if not a.json else []:
            print(f"{r['id']}  {r['agent_id']}  {r['action_type']}  → {r['target']}")
            for why in r.get("reasons") or []:
                print("    " + str((why.get("detail") or why.get("code")) if isinstance(why, dict) else why))
        return 0
    if act in ("approve", "reject"):
        from . import agentic_shield as _ash
        row = next((r for r in _ash.list_outbound_queue(m, status="pending_approval", limit=100) if r["id"] == a.id), None)
        if row is None:
            print(t(f"Нет такого ожидающего действия: {a.id}", f"No such waiting action: {a.id}"), file=sys.stderr)
            return 1
        if act == "approve" and not _owner_tty_confirm([
                t(f"Пропустить один раз: {row['agent_id']} · {row['action_type']} → {row['target']}",
                  f"Let through once: {row['agent_id']} · {row['action_type']} → {row['target']}")], a.id[-6:]):
            return _no_owner_tty()
        _ash.decide_outbound(m, a.id, decision=act)
        print(t("Готово. Одобренное действие пройдёт один раз, если агент повторит его без изменений.",
                "Done. The approved action passes once if the agent repeats it unchanged.") if act == "approve"
              else t("Отклонено.", "Rejected."))
        return 0
    if act == "signer":
        if a.op == "start":
            ok = signer_service.ensure_running(m)
        elif a.op == "stop":
            ok = signer_service.stop()
        else:
            ok = True
        out({"ok": ok, **signer_service.status()})
        return 0 if ok else 1
    try:      # setup
        if not _owner_tty_confirm([
                t("Создать отдельный кошелёк для платежей агента и политику к нему:",
                  "Create a separate wallet for the agent's payments and its policy:"),
                t(f"  получатели: {', '.join(a.payee)}", f"  payees: {', '.join(a.payee)}"),
                t(f"  потолок одного платежа {a.per_tx}, в сутки {a.daily} (мельчайшие единицы, SOL — лампорты)",
                  f"  cap per payment {a.per_tx}, per day {a.daily} (base units; lamports for SOL)")], str(a.daily)):
            return _no_owner_tty()
        res = signer_service.setup(payees=a.payee, per_tx_cap=a.per_tx, daily_cap=a.daily, monthly_cap=a.monthly,
                                   rpc_url=a.rpc)
    except (signer_service.IsolationError, payment_gate.GateError) as exc:
        out({"ok": False, "code": exc.code, "reason": exc.message})
        return 2
    recovery = res.pop("recovery")
    _owner_tty_say(["", t("Ключ восстановления кошелька. Запишите его на бумаге: второй раз он не показывается.",
                          "Recovery key of the wallet. Write it down on paper: it is never shown again."), "  " + recovery, ""])
    out({"ok": True, **res, "signer_started": signer_service.ensure_running(m)})
    return 0


def cmd_pay_sign(m, a) -> int:
    """14.12.2026: владелец подписывает инвойс; агент не может поменять в нём ни поля.

    16.12.2026 (аудит Анкаа, PG-3): ключ инвойсов лежит в окружении, а окружение наследует любой процесс, запущенный из
    той же оболочки, — поэтому подпись идёт только после подтверждения владельца на терминале: сумма и получатель
    показываются, сумму надо набрать. Обхода флагом нет; программная подпись — `payment_gate.sign_invoice` с ключом."""
    import time as _time
    import uuid as _uuid
    from . import payment_gate
    try:
        payment_gate.assert_pubkey(a.destination)
        if a.mint:
            payment_gate.assert_pubkey(a.mint)
    except payment_gate.GateError as e:
        print(json.dumps({"code": e.code, "reason": e.message}, ensure_ascii=False))
        return 2
    amount, key = int(a.amount), _invoice_key()
    if amount <= 0:
        print(json.dumps({"code": "amount_range", "reason": "amount must be positive"}, ensure_ascii=False))
        return 2
    lines = [t("Подписать инвойс платёжного шлюза:", "Sign a payment gate invoice:"),
             t(f"  получатель: {a.destination}", f"  payee:  {a.destination}"),
             t(f"  сумма:      {amount} ({'лампорты SOL' if not a.mint else 'мельчайшие единицы токена ' + a.mint})",
               f"  amount: {amount} ({'SOL lamports' if not a.mint else 'base units of token ' + a.mint})"),
             t(f"  задача:     {a.task}, срок {int(a.ttl)} с", f"  task:   {a.task}, valid for {int(a.ttl)} s")]
    if not _owner_tty_confirm(lines, str(amount)):
        return _no_owner_tty()
    inv = payment_gate.sign_invoice({"invoice_id": a.invoice_id or str(_uuid.uuid4()), "destination": a.destination,
                                     "mint": a.mint or "", "amount": amount,
                                     "expires_at": int(_time.time()) + int(a.ttl), "task_id": a.task}, key)
    print(json.dumps(inv, ensure_ascii=False, indent=2))
    return 0


def cmd_pay_check(m, a) -> int:
    """Проверка транзакции шлюзом: печатает решение; при отказе — код и причину, выход 2.

    16.12.2026 (аудит Анкаа, PG-3): `--policy` (и PADAM_PAYMENT_POLICY) задаёт тот, кто запускает команду, то есть
    возможно агент: такой файл принимается только подписанным ключом владельца, а под PADAM_STRICT — не принимается.
    PG-9: битый инвойс — отказ с кодом, а не трассировка."""
    from pathlib import Path
    from . import payment_gate
    try:
        if getattr(a, "policy", None) and config.STRICT:
            raise payment_gate.GateError("policy_path", "--policy is not accepted under PADAM_STRICT")
        inv = payment_gate.strict_json_loads(Path(a.invoice).read_text(encoding="utf-8"))
        tx = Path(a.tx).read_text(encoding="utf-8").strip() if Path(a.tx).is_file() else a.tx
        policy = payment_gate.Policy.load(a.policy, require_signed=True) if getattr(a, "policy", None) \
            else payment_gate.Policy.load()
        d = payment_gate.check(m, tx, inv, policy=policy, invoice_key=_invoice_key(), payer=a.payer)
    except payment_gate.GateError as e:
        print(json.dumps({"allowed": False, "code": e.code, "reason": e.message}, ensure_ascii=False, indent=2))
        return 2
    except (OSError, ValueError) as e:
        print(json.dumps({"allowed": False, "code": "input", "reason": type(e).__name__}, ensure_ascii=False, indent=2))
        return 2
    print(json.dumps(d, ensure_ascii=False, indent=2))
    return 0


def cmd_pay_settle(m, a) -> int:
    """16.12.2026 (ревью PG-1): «не прошла» освобождает потолок, поэтому это шаг владельца, проверившего сеть.

    16.12.2026 (аудит Анкаа, PG-3): и подтверждение, и «не прошла» — только после подтверждения владельца на терминале
    (сумма и получатель повторяются, сумму надо набрать). Программный путь подписанта — `Ledger.settle`."""
    import time as _time
    from . import payment_gate
    owner_checked = bool(getattr(a, "owner_checked_chain", False))
    if a.failed and not owner_checked:
        print(t("Отказ: --failed освобождает потолки. Сначала проверьте подпись транзакции в сети и убедитесь, что "
                "она не прошла, затем добавьте --owner-checked-chain. До этого резерв считается потраченным.",
                "Refused: --failed frees the caps. First check the transaction's signature on chain and make sure it "
                "did not land, then add --owner-checked-chain. Until then the reservation counts as spent."))
        return 2
    payment_gate.Ledger(m.store)
    row = m.store.one("SELECT amount, destination, mint, task_id, status, created_at, payer, message_sha256 "
                      "FROM payment_gate_ledger WHERE id = ?", (a.reservation_id,))
    if row is None:
        print(json.dumps({"reservation_id": a.reservation_id, "status": None}, ensure_ascii=False))
        return 1
    if a.failed and _time.time() - float(row["created_at"]) < payment_gate.FAIL_SETTLE_AFTER_S:
        print(json.dumps({"reservation_id": a.reservation_id, "code": "settle_too_early",
                          "reason": f"the transaction can still land: mark it failed no earlier than "
                                    f"{payment_gate.FAIL_SETTLE_AFTER_S} s after the reservation"}, ensure_ascii=False))
        return 2
    what = t("НЕ ПРОШЁЛ — потолки освободятся", "FAILED — the caps are freed") if a.failed \
        else t("прошёл (CONFIRMED)", "landed (CONFIRMED)")
    lines = [t(f"Закрыть резерв {a.reservation_id} как: {what}", f"Settle reservation {a.reservation_id} as: {what}"),
             t(f"  получатель: {row['destination']}", f"  payee:  {row['destination']}"),
             t(f"  сумма:      {row['amount']} {row['mint'] or 'лампорты SOL'}", f"  amount: {row['amount']} {row['mint'] or 'SOL lamports'}"),
             t(f"  задача:     {row['task_id']}, сейчас {row['status']}", f"  task:   {row['task_id']}, now {row['status']}")]
    if not _owner_tty_confirm(lines, str(row["amount"])):
        return _no_owner_tty()
    try:
        payment_gate.Ledger(m.store).settle(a.reservation_id, confirmed=not a.failed, reason=a.reason or "",
                                            owner_checked=bool(a.failed and owner_checked))
    except payment_gate.GateError as e:
        print(json.dumps({"reservation_id": a.reservation_id, "code": e.code, "reason": e.message}, ensure_ascii=False))
        return 2
    row = m.store.one("SELECT status FROM payment_gate_ledger WHERE id = ?", (a.reservation_id,))
    print(json.dumps({"reservation_id": a.reservation_id, "status": row["status"] if row else None}, ensure_ascii=False))
    return 0 if row else 1


def cmd_ingest_status(m, a) -> int:
    from . import doc_ingest
    print(json.dumps(doc_ingest.status(m, a.collection), ensure_ascii=False, indent=2))
    return 0


def cmd_access(m, a) -> int:
    """ТОП-10 v2 Пункт 2: панель прав приложений и хешируемый журнал доступа."""
    from . import app_acl
    sub_cmd = getattr(a, "access_cmd", "list")
    if sub_cmd == "list":
        print(json.dumps({"policies": app_acl.list_policies(m.store)}, ensure_ascii=False, indent=2))
        return 0
    if sub_cmd == "set":
        scopes = [s.strip() for s in a.scopes.split(",") if s.strip()] if a.scopes else None
        tools = [t.strip() for t in a.tools.split(",") if t.strip()] if a.tools else None
        pol = app_acl.set_policy(
            m.store, a.client_id, status=a.status, allowed_scopes=scopes, allowed_tools=tools, note=a.note
        )
        print(json.dumps(pol, ensure_ascii=False, indent=2))
        return 0
    if sub_cmd == "events":
        evs = app_acl.list_events(m.store, client_id=a.client_id, limit=a.limit)
        print(json.dumps({"events": evs}, ensure_ascii=False, indent=2))
        return 0
    if sub_cmd == "verify":
        res = app_acl.verify_audit_chain(m.store)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res.get("valid") else 2
    return 1


def cmd_bench_compare(m, a) -> int:
    """Живой оффлайн-бенчмарк ($0, без сети) PADAM vs BM25 vs Vector vs Substring."""
    from . import bench_compare as _bc

    res = _bc.run_live_benchmark(
        size=int(getattr(a, "size", 2000) or 2000),
        seed=int(getattr(a, "seed", 42) or 42),
        save_path=(getattr(a, "out", "") or None),
    )
    if getattr(a, "json", False):
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(
            f"PADAM bench-compare | size={res['size']} | ingest={res['ingest_ms']}ms ({res['writes_per_sec']} rec/s) "
            f"| conflicts={res['conflicts_detected']}/{res['conflicts_expected']} ({res['conflicts_ms']}ms) "
            f"| safety={res['injections_quarantined']}/{res['injections_total']} | sha256={res['report_sha256'][:16]}…"
        )
        for eng, st in res["engines"].items():
            print(f"  - {eng:18s}: Recall@5={st['recall_at_5']*100:5.1f}% ({st['hits']}/{st['queries']}) | p50={st['p50_ms']}ms | p95={st['p95_ms']}ms")
    return 0


def cmd_aifa_sec(m, a) -> int:
    """Эталонный автономный бенчмарк AIFaSecurity (100 критериев, $0, без LLM)."""
    from .aifa_sec_bridge import aifa_sec_module
    run_aifa_sec = aifa_sec_module("run_aifa_sec")
    argv = ["--target", a.target]
    if a.path:
        argv.extend(["--path", a.path])
    if a.out_html:
        argv.extend(["--out-html", a.out_html])
    if a.out_svg:
        argv.extend(["--out-svg", a.out_svg])
    if a.out_json:
        argv.extend(["--out-json", a.out_json])
    if a.no_write:
        argv.append("--no-write")
    if a.json_out:
        argv.append("--json")
    return run_aifa_sec.main(argv)


def cmd_badge(m, a) -> int:
    """ТОП-10 v4 Пункт 9: виральная карточка суверенности (SVG + Markdown)."""
    from pathlib import Path
    from . import badge
    rep = Path(a.report) if getattr(a, "report", None) else None
    out_svg = Path(a.out_svg) if getattr(a, "out_svg", None) else None
    res = badge.generate_sovereignty_badge(report_path=rep, out_svg=out_svg)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("status") == "ok" else 2


def cmd_playground(m, a) -> int:
    """ТОП-10 v4 Пункт 8: 60-секундный интерактивный вау-тур в :memory:."""
    from . import playground
    res = playground.run_60s_tour()
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("status") == "ok" else 1


def cmd_team(m, a) -> int:
    """ТОП-10 v4 Пункт 4: командная память проекта в Git (.padam/team.memcube)."""
    from pathlib import Path
    from . import team_sync
    sub_cmd = getattr(a, "team_cmd", "sync")
    if sub_cmd == "export":
        res = team_sync.export_team_vault(
            m,
            project_dir=Path(a.project_dir),
            scope=a.scope,
            passphrase=a.passphrase,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if sub_cmd == "sync":
        trusted = {x.strip() for x in a.trust_author.split(",") if x.strip()} if a.trust_author else set()
        res = team_sync.sync_team_vault(
            m,
            project_dir=Path(a.project_dir),
            scope=a.scope,
            passphrase=a.passphrase,
            trusted_authors=trusted,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    return 1


def cmd_migrate(m, a) -> int:
    """Переезд из ChatGPT, Claude, Gemini, Grok, DeepSeek, Copilot, Perplexity, Mem0, Zep, Obsidian, Notion.

    --from auto определяет источник по содержимому файла, папки или .zip; --preview показывает, что будет
    импортировано, ничего не записывая; --undo SNAPSHOT_ID отменяет импорт (откат с квитанциями).
    """
    from . import migrate
    if getattr(a, "undo", None):
        res = migrate.undo_import(m, snapshot_id=a.undo, scope=a.scope)
    elif getattr(a, "preview", False):
        res = migrate.preview(source=a.source, input_path=a.path)
    else:
        if not a.path:
            print("path is required", file=sys.stderr)
            return 2
        res = migrate.migrate_from_source(
            m,
            source=a.source,
            input_path=a.path,
            scope=a.scope,
            dry_run=bool(a.dry_run),
            guarded=not bool(getattr(a, "trusted", False)),
            hold_all=bool(getattr(a, "hold_all", False)),
        )
    print(json.dumps(res, ensure_ascii=False, indent=2, default=str))
    return 0


def cmd_compact(m, a) -> int:
    """ТОП-10 v3 Пункт 5: локальная иерархическая компакция старых событий."""
    from . import compaction
    res = compaction.compact_events(
        m,
        scope=a.scope,
        min_age_days=a.min_age_days,
        batch_size=a.batch_size,
        dry_run=a.dry_run,
        force=bool(getattr(a, "force", False)),
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def cmd_pack_extension(m, a) -> int:
    """ТОП-10 v4 Пункт 2: сборка .mcpb (.dxt) пакета для Claude Desktop."""
    from pathlib import Path
    from . import pack_extension
    res = pack_extension.build_mcpb_bundle(Path(a.out), user_id=getattr(a, "user", "default") or "default")
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


class _Разбор(argparse.ArgumentParser):
    """Без команды и при опечатке — короткая подсказка, а не перечень из сотни команд (третий проверяющий, 26.12.2026)."""

    def error(self, message):
        import re
        import difflib
        выбор = next((x for x in self._actions if isinstance(x, argparse._SubParsersAction)), None)
        if выбор is not None:
            нет = re.match(rf"argument {re.escape(str(выбор.dest))}: invalid choice: '(.*?)'", message)
            if нет:
                похожие = difflib.get_close_matches(нет[1], list(выбор.choices), n=3, cutoff=0.6)
                self.exit(2, t(f"Нет такой команды: {нет[1]}." + (f" Похожие: {', '.join(похожие)}." if похожие else ""),
                               f"No such command: {нет[1]}." + (f" Similar: {', '.join(похожие)}." if похожие else ""))
                          + t(f" Полный список: {self.prog} --help\n", f" Full list: {self.prog} --help\n"))
            if self.prog == "padam" and message.endswith(f"required: {выбор.dest}"):
                self.exit(2, t("С чего начать:\n  padam terms      прочитать и принять лицензию\n  padam setup      подключить память к вашим агентам\n"
                               "  padam studio     открыть приложение\n  padam remember   запомнить\n  padam recall     найти\nПолный список: padam --help\n",
                               "Where to start:\n  padam terms      read and accept the license\n  padam setup      connect the memory to your agents\n"
                               "  padam studio     open the application\n  padam remember   store a memory\n  padam recall     search\nFull list: padam --help\n"))
        super().error(message)


def _поверх_памяти(a) -> str | None:
    """Файл отчёта, указанный поверх базы памяти: на Linux и macOS он заменил бы её молча."""
    for имя in ("out", "out_json", "out_html", "out_sarif", "out_md", "md_out"):
        путь = getattr(a, имя, None)
        if путь and a.fn is not cmd_demo and os.path.isfile(путь):
            with open(путь, "rb") as f:
                if f.read(16) == b"SQLite format 3\x00":
                    return t(f"{путь} — база данных, отчёт её стёр бы. Укажите другое имя файла.",
                             f"{путь} is a database and the report would erase it. Choose another file name.")
    return None


def cmd_setup(m, a) -> int:
    """ТОП-10 v4 Пункт 1: авто-установка PADAM MCP в IDE и AI-клиенты с обязательным согласием."""
    from pathlib import Path
    from . import setup_clients, terms_gate
    own_mem = False
    if m is None and not bool(a.dry_run):
        from .store import Store
        m = Memory(user_id=getattr(a, "user", "default") or "default", store=Store(a.db) if getattr(a, "db", "") else None)
        own_mem = True
    try:
        if not bool(a.dry_run):
            терминалу = os.environ.get("PADAM_ACCEPT_LICENSE_SHA256") and not getattr(a, "accept_terms", False)
            if терминалу:
                terms_gate.license_gate_message(m)       # сервер без экрана: согласие по отпечатку текста, как у сервера MCP
            st = terms_gate.terms_status(m, lang=язык())
            if not st["accepted"]:
                if bool(getattr(a, "accept_terms", False)):
                    # 04.12.2026 (Сестра): и при --accept-terms человек видит, что принимает, — сводка и 3 пункта в stderr,
                    # чтобы JSON в stdout для скриптов не ломался.
                    print("=== PADAM LICENSE 1.3 — CODE ETERNAL TERMS & EARNING COMMISSION (accepted via --accept-terms) ===",
                          file=sys.stderr)
                    print(st["copy"].get("summary", ""), file=sys.stderr)
                    for chk in st["copy"]["checks"]:
                        print(" * " + chk["label"], file=sys.stderr)
                    terms_gate.accept_terms(m, accept_license=True, accept_commission=True, accept_no_bypass=True,
                                            read_proof={"via": "--accept-terms", "scrolled_to_end": False})
                elif _человек_рядом():
                    # Р5 (09.12.2026): в терминале — полный текст постранично до конца, затем согласие.
                    принял = terms_gate.interactive_accept(m, lang=язык())
                    if принял is None:   # ввода нет — как раньше: подсказка про --accept-terms
                        print(json.dumps({
                            "ok": False,
                            "error": "terms_acceptance_required",
                            "hint": "Read the PADAM License 1.3 (https://github.com/MaksimGalatin/padam-nocturne/blob/main/LICENSE), the Platform Terms (https://aifa.works/terms) and the Privacy Policy (https://aifa.works/privacy), then pass --accept-terms to confirm all 3 rules.",
                        }, ensure_ascii=False))
                        return 2
                    if not принял:
                        print(json.dumps({"ok": False, "error": "terms_not_accepted",
                                          "hint": t("Лицензия не принята, ничего не установлено. Повторить: та же команда; принять — I ACCEPT",
                                                    "The License was not accepted and nothing was installed. Run the same command again; type I ACCEPT to accept")},
                                         ensure_ascii=False))
                        return 2
                else:
                    print(json.dumps({
                        "ok": False,
                        "error": "terms_acceptance_required",
                        "hint": "Read the PADAM License 1.3 (https://github.com/MaksimGalatin/padam-nocturne/blob/main/LICENSE), the Platform Terms (https://aifa.works/terms) and the Privacy Policy (https://aifa.works/privacy), then pass --accept-terms to confirm all 3 rules.",
                    }, ensure_ascii=False))
                    return 2
        clients = [c.strip() for c in (a.client or "").split(",") if c.strip()]
        res = setup_clients.setup_clients(
            clients=clients or None,
            all_detected=bool(a.all),
            project_dir=Path(a.project_dir),
            db_path=Path(a.db or config.DB_PATH).resolve(),       # та же память, что у этой команды, с учётом PADAM_DB
            user_id=getattr(a, "user", "default") or "default",
            dry_run=bool(a.dry_run),
            verify=bool(a.verify),
        )
        print(json.dumps({**res, "memory_file": str(Path(a.db or config.DB_PATH).resolve())}, ensure_ascii=False, indent=2))
        return 1 if res.get("failed_count") else 0
    finally:
        if own_mem and m is not None:
            try:
                m.close()
            except Exception:
                pass


def _хук_инструмента(a, hooks) -> int:
    """Хук перед вызовом инструмента отвечает всегда: база занята или испорчена — решает человек, а не тишина."""
    from .store import Store
    mem = None
    try:
        mem = Memory(user_id=a.user, store=Store(a.db) if a.db else None)
        return cmd_hooks(mem, a)
    except Exception as e:      # noqa: BLE001 — упавший хук клиент считает разрешением
        print(json.dumps(hooks.check_failed_output(a.client, a.event, e), ensure_ascii=False))
        return 0
    finally:
        if mem is not None:
            with contextlib.suppress(Exception):
                mem.close()


def cmd_hooks(m, a) -> int:
    """ТОП-10 v2 Пункт 1: управление хуками жизненного цикла (install/run/status)."""
    from pathlib import Path
    from . import hooks
    sub_cmd = getattr(a, "hooks_cmd", "status")
    if sub_cmd == "install":
        res = hooks.install_hooks(
            a.client,
            project_dir=Path(a.project_dir),
            scope=a.scope,
            token_budget=a.budget,
            dry_run=a.dry_run,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if sub_cmd == "status":
        res = hooks.hooks_status(Path(a.project_dir))
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if sub_cmd == "run":
        query = a.query or ""
        tool_name = a.tool_name or ""
        tool_input = None
        if not query and not _человек_рядом():
            try:
                # Клиенты пишут в UTF-8, а sys.stdin на Windows читает в кодировке системы.
                raw = getattr(sys.stdin, "buffer", None)
                raw_in = (raw.read().decode("utf-8", "replace") if raw is not None else sys.stdin.read()).lstrip("\ufeff").strip()
                if raw_in.startswith("{"):
                    payload = json.loads(raw_in)
                    query = str(payload.get("prompt") or payload.get("query") or "")
                    tool_name = tool_name or str(payload.get("tool_name") or "")
                    tool_input = payload.get("tool_input")
                elif raw_in:
                    query = raw_in
            except (ValueError, RecursionError, OSError) as e:
                # Человек сам назвал инструмент в --tool-name, а входных данных нет: проверять нечего.
                if a.event in hooks.TOOL_EVENTS and not (a.tool_name and isinstance(e, OSError)):
                    print(json.dumps(hooks.check_failed_output(a.client, a.event, "unreadable hook input"), ensure_ascii=False))
                    return 0
        res = hooks.render_hook_context(
            m,
            event=a.event,
            query=query,
            scope=a.scope,
            token_budget=a.budget,
            tool_name=tool_name,
            briefing=bool(getattr(a, "briefing", False)),
            force=bool(getattr(a, "on", False)),
            tool_input=tool_input,
            client=a.client,
        )
        print(json.dumps({"hookSpecificOutput": res["hookSpecificOutput"], **res.get("top_level", {})}, ensure_ascii=False))
        return 0
    return 1


def cmd_seal_status(m, a) -> int:
    """Шаг 5 Легенды: статус аппаратных возможностей и печати PADAMHW1."""
    from pathlib import Path
    from . import hardware_seal
    db_target = Path(a.db) if a.db else config.DB_PATH
    sealed = hardware_seal.is_sealed_database(db_target)
    caps = hardware_seal.probe_hardware_capabilities()
    out = {
        "db": str(db_target),
        "sealed": sealed,
        "hw_seal_env_enabled": bool(config.mcp_hw_seal_enabled()),
        "capabilities": caps,
    }
    if sealed:
        hdr = hardware_seal.read_seal_header(db_target)
        out["header"] = {
            "mode": hdr.get("mode"),
            "rp_id": hdr.get("rp_id"),
            "sealed_at": hdr.get("sealed_at"),
            "plain_size": hdr.get("plain_size"),
            "plain_sha256": hdr.get("plain_sha256"),
        }
    if a.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(
            f"Hardware Seal: db={db_target} sealed={sealed} dpapi={caps['dpapi_available']} "
            f"webauthn={caps['webauthn_dll']} platform_auth={caps.get('platform_authenticator_available')}"
        )
    return 0


def cmd_seal(m, a) -> int:
    """Шаг 5 Легенды: запечатать файл БД аппаратной печатью PADAMHW1 (DPAPI / Windows Hello WebAuthn)."""
    from pathlib import Path
    from . import hardware_seal
    db_target = Path(a.db) if a.db else config.DB_PATH
    rp_id = getattr(a, "rp_id", "padam.local")
    if a.mode in ("webauthn", "webauthn+dpapi"):
        from . import webauthn_win
        tok = webauthn_win.WindowsWebAuthnToken.enroll(rp_id=rp_id)
        seal_mode = "fido2" if a.mode == "webauthn" else "fido2+dpapi"
        res = hardware_seal.seal_database(db_target, mode=seal_mode, fido2_token=tok, rp_id=rp_id)
    else:
        res = hardware_seal.seal_database(
            db_target, mode=a.mode, rp_id=rp_id,
            allow_insecure_test_token=bool(getattr(a, "insecure_test_token", False)),
        )
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"Sealed {res['db']} (mode={res['mode']}, bytes={res['container_size']})")
    return 0


def cmd_unseal(m, a) -> int:
    """Шаг 5 Легенды: распечатать файл БД (DPAPI / Windows Hello WebAuthn)."""
    from pathlib import Path
    from . import hardware_seal
    db_target = Path(a.db) if a.db else config.DB_PATH
    hdr = hardware_seal.read_seal_header(db_target)
    use_wa = bool(getattr(a, "webauthn", False)) or hdr.get("mode") in ("fido2", "fido2+dpapi")
    res = hardware_seal.unseal_database(
        db_target, use_webauthn=use_wa,
        allow_insecure_test_token=bool(getattr(a, "insecure_test_token", False)),
    )
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"Unsealed {res['db']} (mode={res['mode']}, bytes={res['plain_size']})")
    return 0


def cmd_dlp_proxy(m: Memory, a) -> int:
    """15.12.2026: команда была описана в README, а в программе её не было — прокси запускался только из Python."""
    from .dlp_shield import make_dlp_proxy_server
    try:
        srv, url, tok = make_dlp_proxy_server(m, upstream_url=a.upstream or None, host=a.host, port=a.port, token=a.token or None)
    except ValueError as e:
        print(t("Отказ: ", "Refused: ") + str(e), file=sys.stderr)
        return 2
    print(t(f"DLP-прокси на {url} (только этот компьютер)", f"DLP proxy at {url} (this computer only)"))
    print(t("Заголовок: Authorization: Bearer ", "Header: Authorization: Bearer ") + tok, flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


def cmd_dlp_stats(m: Memory, a) -> int:
    """Шаг 3 Легенды: статистика локального DLP-сейфа секретов."""
    from .dlp_shield import DlpShield
    st = DlpShield(m).stats()
    st["enabled"] = bool(config.mcp_dlp_shield_enabled())
    if a.json:
        print(json.dumps(st, ensure_ascii=False, indent=2))
    else:
        print(
            f"DLP Shield enabled={st['enabled']} unique_aliases={st['unique_aliases']} "
            f"total_interceptions={st['total_interceptions']}"
        )
    return 0


def cmd_snapshot(m: Memory, a) -> int:
    """Шаг 2 Легенды: создать или вывести список когнитивных снапшотов."""
    if a.list_only:
        snaps = m.snapshots(scope=a.scope, limit=a.limit)
        if a.json:
            print(json.dumps(snaps, ensure_ascii=False, indent=2))
        else:
            for s in snaps:
                print(f"{s['id'][:8]}  {s['created_at'][:19]}  {s['name']}  records={s['record_count']}  sha={s['state_sha256'][:12]}")
        return 0
    res = m.snapshot(name=a.name, scope=a.scope, note=a.note or "")
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"Snapshot {res['snapshot_id']} ({res['name']}) records={res['record_count']} sha={res['state_sha256'][:16]}")
    return 0


def cmd_rollback(m: Memory, a) -> int:
    """Шаг 2 Легенды: когнитивный откат к снапшоту или моменту as_of."""
    res = m.rollback(
        snapshot_id=a.snapshot_id,
        as_of=a.as_of,
        scope=a.scope,
        dry_run=a.dry_run,
        revoke_after=not a.soft,
        reason=a.reason or "",
    )
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"Rollback {res['status']}: forgotten={len(res.get('forgotten_ids', []))} restored={len(res.get('restored_ids', []))}")
    return 0


def cmd_rem(m: Memory, a) -> int:
    """Шаг 1 Легенды: цикл активного REM-сна (связи, сжатие дубликатов, локальные инсайты)."""
    from . import rem_sleep
    rep = rem_sleep.run_rem_cycle(
        m,
        scope=a.scope,
        dry_run=a.dry_run,
        max_insights=a.max_insights,
        ollama_url=a.ollama_url,
        model=a.model,
    )
    if a.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print(
            t(
                f"REM-сон ({rep['status']}): связей={rep['links_discovered']}, "                f"сжато дубликатов={rep['duplicates_compressed']}, инсайтов={rep['insights_created']}.",
                f"REM sleep ({rep['status']}): links={rep['links_discovered']}, "                f"compressed={rep['duplicates_compressed']}, insights={rep['insights_created']}.",
            )
        )
    return 0


def cmd_audit(m: Memory, a) -> int:
    """Б12: журнал действий (audit_log)."""
    entries = m.audit_log(limit=a.limit, action=a.action, agent_id=a.agent)
    if a.json:
        print(json.dumps(entries, ensure_ascii=False, indent=2))
        return 0
    if not entries:
        print(t("Журнал действий пуст.", "Audit log is empty."))
        return 0
    for e in entries:
        ag = f"  agent={e['agent_id']}" if e.get("agent_id") else ""
        print(f"{e['created_at'][:19]}  [{e['action']:8s}]  actor={e['actor']}{ag}  outcome={e.get('outcome') or '—'}  id={e.get('memory_id') or '—'}")
    return 0


def cmd_verify_receipt(m: Memory, a) -> int:
    """Проверка квитанции забвения из файла. Память для этого не нужна: файл доказывает себя сам."""
    from . import integrity, receipt_proof
    try:
        if os.path.getsize(a.file) > 32 * 1024 * 1024:
            raise ValueError("too large")
        with open(a.file, encoding="utf-8-sig") as f:
            data = json.load(f)
    except (OSError, ValueError, RecursionError) as e:
        print(t(f"Не могу прочитать файл квитанции: {type(e).__name__}. Нужен файл .json, который сохранил PADAM.",
                f"Cannot read the receipt file: {type(e).__name__}. A .json file saved by PADAM is needed."), file=sys.stderr)
        return 2
    text = None
    if a.text_file:
        try:
            with open(a.text_file, encoding="utf-8", newline="") as f:
                text = f.read()
        except (OSError, ValueError) as e:
            print(t(f"Не могу прочитать текст: {type(e).__name__}", f"Cannot read the text: {type(e).__name__}"), file=sys.stderr)
            return 2
    r = receipt_proof.verify(data, text=text, salt_hex=a.salt, public_key_b64=a.key, strict=bool(getattr(a, "strict", False)))
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0 if r["ok"] else 1
    names = {"signature": t("Подпись", "Signature"), "issuer": t("Чей ключ", "Issuer key"), "before_after": t("Память до и после", "Memory before and after"),
             "content": t("Текст записи", "Record text"), "forget_leaf": t("Лист L3", "L3 leaf"), "format": t("Формат", "Format")}
    for c in r["checks"]:
        mark = {True: t("верно", "ok"), False: t("НЕ СХОДИТСЯ", "FAILED"), None: t("нет данных", "not available")}[c["ok"]]
        print(f"{names.get(c['check'], c['check'])}: {mark}. {c['detail']}")
    if r.get("partial") and r.get("signature_valid"):
        print(t(
            f"Охват доказательства: частичный ({r.get('coverage')}); переход не проверен полностью.",
            f"Proof coverage: partial ({r.get('coverage')}); full transition was not verified.",
        ))
    if r["ok"] and data.get("issued_by") == receipt_proof.public_key(integrity.owner_key(m.store)[0]):
        print(t("Квитанцию подписала эта память.", "This memory signed the receipt."))
    print(t("Квитанция верна." if r["ok"] else "Квитанции верить нельзя.", "The receipt is valid." if r["ok"] else "Do not trust this receipt."))
    return 0 if r["ok"] else 1


def cmd_forget(m: Memory, a) -> int:
    выводы = m.derived(a.id)
    if выводы and not a.with_derived:
        print(t(f"{DIM}Из этой записи сделано выводов: {len(выводы)}. Они остаются; чтобы стереть и их — "
                f"padam forget {a.id} --with-derived{RESET}",
                f"{DIM}{len(выводы)} conclusion(s) were drawn from this record. They stay; to wipe them too — "
                f"padam forget {a.id} --with-derived{RESET}"))
        for вывод in выводы:
            строка = m.store.one("SELECT content FROM memory WHERE id = ?", (вывод,))
            print(f"  {DIM}{вывод}  {((строка['content'] or '—') if строка else '—')[:80]}{RESET}")
    if m.revoke(a.id, with_derived=a.with_derived):
        if a.with_derived and выводы:
            print(t(f"Вместе с выводами: {len(выводы)}.", f"Together with {len(выводы)} conclusion(s)."))
        print(t(f"{GREEN}Отозвано.{RESET} Затёрты запись, её версии, копии, отпечаток и исходные эпизоды; якорь сохранён.",
                f"{GREEN}Revoked.{RESET} The record, its versions, copies, fingerprint and source episodes are wiped; the anchor is kept."))
        print(f"{DIM}" + t("Если запись была заякорена, ключ уничтожен — данные в цепи нечитаемы навсегда.",
                           "If the record was anchored, its key is destroyed — the on-chain data is unreadable forever.")
              + f"{RESET}")
        receipt = getattr(m, "_last_receipt", None)
        if receipt and receipt.get("still_mentioned_in"):
            names = {"commitments": t("обещания", "commitments"), "checkpoints": t("точки продолжения", "checkpoints"),
                     "lessons": t("уроки", "lessons"), "agent_messages": t("сообщения агентов", "agent messages"),
                     "branches": t("ветки памяти", "memory branches"), "tasks": t("задачи", "tasks"),
                     "disputes": t("споры", "disputes"), "action_log": t("журнал действий", "action log")}
            print(t("Этот текст ещё записан отдельно, стереть там вручную: ",
                    "This text is also written separately, erase it there by hand: ")
                  + ", ".join(f"{names.get(k, t('другое', 'other'))} — {n}" for k, n in receipt["still_mentioned_in"].items()))
        if getattr(a, "receipt", None) and receipt:
            import html as _html
            out_path = a.receipt
            if out_path.lower().endswith((".html", ".htm")):
                doc = (
                    "<!doctype html><html lang='ru'><head><meta charset='utf-8'>"
                    "<title>PADAM NOCTURNE — Доказательство удаления / Proof of Deletion</title>"
                    "<style>body{font-family:system-ui,sans-serif;max-width:740px;margin:32px auto;padding:24px;"
                    "background:#0a0d14;color:#eef2ff;border:1px solid #1e293b;border-radius:12px}"
                    "h1{font-size:20px;margin:0 0 8px;color:#38bdf8}p{color:#94a3b8;font-size:13px}"
                    "table{width:100%;border-collapse:collapse;margin-top:16px;font-size:13px}"
                    "td{padding:8px 10px;border-bottom:1px solid #1e293b;word-break:break-all}"
                    "td:first-child{color:#94a3b8;width:36%;font-weight:600}"
                    "code{font-family:monospace;color:#e2e8f0}</style></head><body>"
                    "<h1>PADAM NOCTURNE · Доказательство удаления (Proof of Deletion)</h1>"
                    "<p>Удалённый текст не сохранён в этой квитанции. PADAM подтверждает стирание на этом компьютере. Копии, сделанные "
                    "раньше (резервные копии, выгрузки, другие устройства), квитанция не охватывает.</p>"
                    f"<p>{_html.escape(str(receipt.get('proves', '')))} {_html.escape(str(receipt.get('does_not_prove', '')))}</p>"
                    "<table>"
                    f"<tr><td>Receipt ID</td><td><code>{_html.escape(str(receipt.get('receipt_id', '')))}</code></td></tr>"
                    f"<tr><td>Memory ID</td><td><code>{_html.escape(str(receipt.get('memory_id', '')))}</code></td></tr>"
                    f"<tr><td>Forgotten At (UTC)</td><td><code>{_html.escape(str(receipt.get('forgotten_at', '')))}</code></td></tr>"
                    f"<tr><td>Content commitment, SHA-256(salt + text)</td><td><code>{_html.escape(str(receipt.get('content_commitment_sha256') or '—'))}</code></td></tr>"
                    f"<tr><td>Salt (shown once, keep it private)</td><td><code>{_html.escape(str(receipt.get('content_salt_hex') or '—'))}</code></td></tr>"
                    f"<tr><td>Wiped Records Count</td><td><code>{_html.escape(str(receipt.get('wiped_count', 0)))}</code></td></tr>"
                    f"<tr><td>Wiped IDs</td><td><code>{_html.escape(', '.join(receipt.get('wiped_ids', [])))}</code></td></tr>"
                    f"<tr><td>Still mentioned in (rows)</td><td><code>{_html.escape(json.dumps(receipt.get('still_mentioned_in') or {}))}</code></td></tr>"
                    f"<tr><td>With Derived</td><td><code>{_html.escape(str(receipt.get('with_derived', False)))}</code></td></tr>"
                    f"<tr><td>L3 key</td><td><code>{_html.escape(str(receipt.get('key_state', 'unknown')))}</code></td></tr>"
                    f"<tr><td>Anchor TX</td><td><code>{_html.escape(str(receipt.get('anchor_tx') or '—'))}</code></td></tr>"
                    f"<tr><td>Signed with (Ed25519)</td><td><code>{_html.escape(str(receipt.get('issued_by') or '—'))}</code></td></tr>"
                    f"<tr><td>Memory root before</td><td><code>{_html.escape(str((receipt.get('erasure_proof') or {}).get('root_before') or '—'))}</code></td></tr>"
                    f"<tr><td>Memory root after</td><td><code>{_html.escape(str((receipt.get('erasure_proof') or {}).get('root_after') or '—'))}</code></td></tr>"
                    f"<tr><td>Merkle Forget Leaf</td><td><code>{_html.escape(str(receipt.get('leaf_forget_hex', '')))}</code></td></tr>"
                    "</table></body></html>"
                )
                with open(out_path, "w", encoding="utf-8") as f:
                    f.write(doc)
            else:
                with open(out_path, "w", encoding="utf-8") as f:
                    json.dump(receipt, f, ensure_ascii=False, indent=2)
            print(t(f"{GREEN}Квитанция удаления сохранена:{RESET} {out_path}",
                    f"{GREEN}Deletion receipt saved:{RESET} {out_path}"))
        return 0
    _not_found()
    return 1


def cmd_restore_drill(m: Memory, a) -> int:
    """N6 Сестры: учение восстановления — копия → восстановление во временный файл → сверка отпечатка. Живая база не меняется."""
    from . import restore_drill
    r = restore_drill.run_drill(m)
    print(json.dumps(r, ensure_ascii=False, indent=2) if getattr(a, "json", False) else
          (t("✅ Учение восстановления пройдено", "✅ Restore drill passed") if r["ok"] else
           t("❌ Учение восстановления НЕ пройдено", "❌ Restore drill FAILED"))
          + f" · {r['records_restored']} · {r['records_sha256_source']} = {r['records_sha256_restored']} · {r['elapsed_s']} s")
    return 0 if r["ok"] else 1


def cmd_privacy_inventory(m: Memory, a) -> int:
    """N8 Сестры: опись личных данных — какие таблицы, сколько записей, где файл, что уходит наружу."""
    from . import privacy_inventory
    print(json.dumps(privacy_inventory.inventory(m), ensure_ascii=False, indent=2))
    return 0


def cmd_plugin(m: Memory, a) -> int:
    """B6 Сестры: плагины сообщества — список, одобрение владельцем (по отпечатку кода), отзыв, запуск инструмента."""
    from . import plugins
    if a.op == "list":
        r = plugins.list_plugins()
    elif a.op == "approve":
        r = plugins.approve(a.name)
    elif a.op == "revoke":
        r = plugins.revoke(a.name)
    else:
        r = plugins.run_tool(m, a.name, json.loads(a.args or "{}"))
    print(json.dumps(r, ensure_ascii=False, indent=2, default=str))
    return 0


def cmd_latency(m: Memory, a) -> int:
    """B1 Сестры: сводка задержек MCP-инструментов за день из локального журнала (p50/p95, цель p95 < 200 мс)."""
    from . import observability
    r = observability.latency_summary(getattr(a, "day", None))
    print(json.dumps(r, ensure_ascii=False, indent=2))
    return 0


def cmd_doctor(m: Memory, a) -> int:
    """0.4.2: состояние безопасности одним отчётом (внешний разбор 09.11.2026: настроек много, и неверный
    выключатель равен утечке). Ничего не меняет. Код выхода 1, если есть хоть одно предупреждение."""
    import stat
    from . import __version__, keyvault
    предупреждений = 0

    def строка(ok, ru, en):
        nonlocal предупреждений
        предупреждений += 0 if ok else 1
        print(("  ok    " if ok else "  WARN  ") + t(ru, en))

    print(f"padam-nocturne {__version__} · {m.store.path}")
    print(t("  info  строгий профиль: ", "  info  strict profile: ")
          + ("PADAM_STRICT=1" if config.STRICT else t("нет (PADAM_STRICT=1 включает)", "no (PADAM_STRICT=1 turns it on)")))
    for имя in config.strict_ignored():
        print(t(f"  info  {имя} отменён строгим профилем", f"  info  {имя} overridden by the strict profile"))
    for имя, что in config.unsafe_settings():
        строка(False, f"{имя}: {что}", f"{имя}: {что}")
    from . import guard_runtime as _gr
    _gs, _gt = _gr.status(m), _gr.run_test(m, where="doctor")
    строка(_gs["on"], t("Guard включён: действия наружу проверяются до отправки", "Guard is on: outgoing actions are checked before they leave")
           if _gs["on"] else t("Guard ВЫКЛЮЧЕН — включить: padam guard on", "Guard is OFF — turn on: padam guard on"),
           "Guard is on: outgoing actions are checked before they leave" if _gs["on"] else "Guard is OFF — turn on: padam guard on")
    строка(_gt["ok"], f"самопроверка Guard: {_gt['passed']} из {_gt['total']}", f"Guard self-test: {_gt['passed']} of {_gt['total']}")
    print("  info  " + t("платежи: ", "payments: ") + str(_gs["payments"]["detail"]))
    from . import housekeeping as _hk
    _bp = _hk.backup_plan(m)
    print("  info  " + (t(f"автоматическая копия: раз в {_bp['interval_hours']} ч в {_bp['folder']}; последняя: {_bp['last_at'] or 'ещё не было'}",
                          f"automatic backup: every {_bp['interval_hours']} h to {_bp['folder']}; last: {_bp['last_at'] or 'not yet'}")
                        if _bp["enabled"] else t(f"автоматическая копия не делается: {_bp['reason']}", f"no automatic backup: {_bp['reason']}")))
    строка(config.HOLD_EXTERNAL, _msg("внешний текст ждёт проверки владельцем (PADAM_HOLD_EXTERNAL)", "external text waits for the owner's review (PADAM_HOLD_EXTERNAL)"),
           "outside text waits for the owner's review (PADAM_HOLD_EXTERNAL)")
    print(t("  info  каждая запись агента ждёт владельца: ", "  info  every agent write waits for the owner: ")
          + ("PADAM_MCP_REVIEW_ALL=1" if config.MCP_REVIEW_ALL else t("нет (PADAM_MCP_REVIEW_ALL=1 включает)",
                                                                       "no (PADAM_MCP_REVIEW_ALL=1 turns it on)")))
    защищены = keyvault.is_enabled(m)
    if not защищены and keyvault.plain_count(m) == 0:      # новая память: защищать ещё нечего, предупреждение было бы ложным
        print(t("  info  ключей записей пока нет; пароль для них: padam protect-keys",
                "  info  no record keys yet; a passphrase for them: padam protect-keys"))
    else:
        строка(защищены, _msg(f"ключи записей защищены паролем; открытых: {keyvault.plain_count(m)}",
            f"record keys are protected by a passphrase; unprotected: {keyvault.plain_count(m)}")
               if защищены else _msg(f"ключи записей НЕ защищены паролем, открытых: {keyvault.plain_count(m)} — padam protect-keys",
                   f"record keys are NOT protected by a passphrase, unprotected: {keyvault.plain_count(m)} — padam protect-keys"),
               f"record keys protected by a passphrase; in clear: {keyvault.plain_count(m)}"
               if защищены else f"record keys NOT protected by a passphrase, in clear: {keyvault.plain_count(m)} — padam protect-keys")
    if os.name == "posix":
        for путь, нужно in ((m.store.path, 0o600), (m.store.path.parent, 0o700)):
            права = stat.S_IMODE(os.stat(путь).st_mode)
            строка(права & 0o077 == 0, f"права {oct(права)} у {путь}", f"mode {oct(права)} on {путь}")
    else:
        print(t("  info  права файлов: Windows — доступ задаётся учётной записью, не битами режима",
                "  info  file modes: Windows — access is set by the user account, not mode bits"))
    # 0.4.4 (досье Antigravity 09.11.2026): целостность файла и надёжность записи на диск.
    with m.store._lock:
        проверка = m.store.conn.execute("PRAGMA quick_check").fetchone()[0]
        журнал = m.store.conn.execute("PRAGMA journal_mode").fetchone()[0]
        синхр = m.store.conn.execute("PRAGMA synchronous").fetchone()[0]
    строка(проверка == "ok", _msg(f"целостность базы (PRAGMA quick_check): {проверка}", f"database integrity (PRAGMA quick_check): {проверка}"),
           f"database integrity (PRAGMA quick_check): {проверка}")
    строка(синхр >= 2, _msg(f"запись на диск: журнал {журнал}, synchronous {синхр} (2 = FULL)", f"writing to disk: journal {журнал}, synchronous {синхр} (2 = FULL)"),
           f"writes to disk: journal {журнал}, synchronous {синхр} (2 = FULL)")
    print(t("  info  забывание не достаёт до блоков, которые хранит сама система (copy-on-write, журнал ФС, SSD): "
            "нужно шифрование всего диска (BitLocker, FileVault, LUKS)",
            "  info  forgetting cannot reach blocks the system itself keeps (copy-on-write, filesystem journal, SSD): "
            "use full-disk encryption (BitLocker, FileVault, LUKS)"))
    токен = os.environ.get("PADAM_API_TOKEN")
    print(t("  info  REST API: ", "  info  REST API: ") + (t("постоянный токен задан", "a fixed token is set") if токен
          else t("токен создаётся при каждом запуске", "a token is created on every start")))
    from . import agentic_shield as _ash_d
    if _ash_d.is_alarm_lock(m):
        строка(False, "сработала тревога: каждая запись агента ждёт вас; снять — Студия, раздел Guard, или `padam shield unlock --confirm`",
               "an alarm is on: every agent write waits for you; lift it in Studio (Guard) or with `padam shield unlock --confirm`")
    from . import doctor as _doctor
    deep = _doctor.run_doctor(m, fix=bool(getattr(a, "fix", False)))
    checks = deep["checks"]
    строка(checks["sqlite_integrity"]["ok"],
           _msg(f"глубокая проверка SQLite: {checks['sqlite_integrity']['result']}", f"deep SQLite check: {checks['sqlite_integrity']['result']}"),
           f"deep SQLite integrity: {checks['sqlite_integrity']['result']}")
    строка(checks["fts5"]["ok"],
           _msg(f"индекс FTS5: {checks['fts5']['detail']}", f"FTS5 index: {checks['fts5']['detail']}"),
           f"FTS5 index: {checks['fts5']['detail']}")
    строка(bool(checks["app_access_audit_chain"].get("valid", checks["app_access_audit_chain"].get("ok", True))),
           _msg(f"SHA-256 цепь app_access_event: проверено {checks['app_access_audit_chain'].get('count', checks['app_access_audit_chain'].get('checked', 0))}",
               f"SHA-256 chain app_access_event: checked {checks['app_access_audit_chain'].get('count', checks['app_access_audit_chain'].get('checked', 0))}"),
           f"app_access_event SHA-256 chain: checked {checks['app_access_audit_chain'].get('count', checks['app_access_audit_chain'].get('checked', 0))}")
    строка(checks["dangling_links"] == 0,
           _msg(f"висячих рёбер memory_link: {checks['dangling_links']}", f"dangling memory_link edges: {checks['dangling_links']}"),
           f"dangling memory_link edges: {checks['dangling_links']}")
    print(t(f"  info  записей без learned_at: {checks['missing_learned_at']}",
            f"  info  records missing learned_at: {checks['missing_learned_at']}"))
    if deep["fix_applied"]:
        print(t(f"  info  снапшот перед лечением: {deep['snapshot_id']}; действия: {', '.join(deep['actions'])}",
                f"  info  pre-fix snapshot: {deep['snapshot_id']}; actions: {', '.join(deep['actions'])}"))

    s = m.stats()
    if getattr(a, "json", False):
        print(json.dumps({"warnings": предупреждений, "deep": deep, "stats": s}, ensure_ascii=False, indent=2))
        return 1 if (предупреждений or not deep["ok"]) else 0
    print(t(f"  info  векторы: {s['backend']}; ждут проверки: {s['quarantined']}; другой модели: {s['stale_vectors']}",
            f"  info  vectors: {s['backend']}; waiting for review: {s['quarantined']}; of another model: {s['stale_vectors']}"))
    print(t(f"Предупреждений: {предупреждений}", f"Warnings: {предупреждений}"))
    return 1 if предупреждений else 0


def cmd_health_report(m: Memory, a) -> int:
    """Единый отчёт состояния базы, размеров WAL/SHM, индексов и аудит-цепей."""
    from . import doctor as _doctor

    rep = _doctor.health_report(m, truncate_wal=bool(getattr(a, "truncate_wal", False)))
    if getattr(a, "json", False):
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        f = rep["files"]
        print(f"PADAM v{rep['version']} | ok={rep['ok']} | db={f['db_bytes']} B | wal={f['wal_bytes']} B")
        print(f"indexes={rep['indexes']['ok']} ({rep['indexes']['present_count']}) | doctor_issues={rep['doctor']['issues_count']}")
    return 0 if rep["ok"] else 1


def cmd_backup(m: Memory, a) -> int:
    """Создаёт согласованную (и по желанию зашифрованную AES-256-GCM) резервную копию с проверкой SHA-256."""
    from . import backup as _backup, keyvault

    passphrase = getattr(a, "passphrase", None)
    want_encrypt = bool(getattr(a, "encrypt", False) or passphrase or str(a.path).lower().endswith(".padambak"))
    try:
        info = _backup.create_backup_file(m, a.path, passphrase=passphrase, encrypt=want_encrypt, overwrite=False)
    except FileExistsError as exc:
        print(str(exc))
        return 2
    if want_encrypt:
        print(t(
            f"{GREEN}Зашифрованная копия:{RESET} {info['path']} ({info['size_bytes']} байт, "
            f"SHA-256 БД={info['db_sha256']}, SHA-256 архива={info['archive_sha256']})",
            f"{GREEN}Encrypted backup:{RESET} {info['path']} ({info['size_bytes']} bytes, "
            f"DB SHA-256={info['db_sha256']}, Archive SHA-256={info['archive_sha256']})",
        ))
    else:
        print(t(
            f"Копия: {info['path']} ({info['size_bytes']} байт), целостность: {info['integrity']}, SHA-256={info['db_sha256']}",
            f"Backup: {info['path']} ({info['size_bytes']} bytes), integrity: {info['integrity']}, SHA-256={info['db_sha256']}",
        ))
        print(t(f"Вернуть память из этой копии: padam restore \"{info['path']}\". Файл .owner.key рядом с ней храните вместе с копией.",
                f"To bring the memory back: padam restore \"{info['path']}\". Keep the .owner.key file next to it together with the backup."))
        if not keyvault.is_enabled(m):
            print(t("Внимание: ключи записей не защищены паролем — используйте --encrypt/--passphrase или padam protect-keys.",
                    "Note: record keys are not protected by a passphrase — use --encrypt/--passphrase or padam protect-keys."))
    return 0 if info.get("ok") else 1


def cmd_recovery_code(m: Memory, a) -> int:
    """Код, которым копия без пароля открывается на другом компьютере."""
    from . import backup as _backup
    print(_backup.recovery_code(m))
    print(t("Запишите код на бумаге или в менеджер паролей: без него и без пароля копия не откроется, если этот диск сломается. "
            "Кто знает код, откроет копию.",
            "Write the code down or keep it in a password manager: without it or a passphrase the backup cannot be opened if this "
            "disk fails. Anyone who knows the code can open the backup."), file=sys.stderr)
    return 0


def cmd_restore_backup(m: Memory, a) -> int:
    """Восстанавливает память из зашифрованной резервной копии .padambak со сверкой SHA-256 до и после."""
    from . import backup as _backup

    target = getattr(a, "path", None) or getattr(a, "id", "")
    try:
        res = _backup.restore_backup_file(
            m,
            target,
            passphrase=getattr(a, "passphrase", None),
            target_db_path=getattr(a, "to", None),
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"{RED}{exc}{RESET}")
        return 2
    print(t(
        f"{GREEN}Восстановлено:{RESET} {res['restored_to']} (записей: {res['records_total']}, "
        f"SHA-256 до={res['checksum_before'][:16]}…, после={res['records_sha256_after'][:16]}…, сверка={res['checksum_match']})",
        f"{GREEN}Restored:{RESET} {res['restored_to']} (records: {res['records_total']}, "
        f"SHA-256 before={res['checksum_before'][:16]}…, verified={res['checksum_match']})",
    ))
    if res.get("note"):
        print(res["note"])
    return 0 if res.get("checksum_match") else 1


def cmd_l3(m: Memory, a) -> int:
    """L3: новое → пакет шифротекстов в Arweave → корень Меркла в Solana."""
    import os
    from . import anchor
    wallet = a.arweave_wallet or os.environ.get("PADAM_ARWEAVE_WALLET")
    keypair = a.solana_keypair or os.environ.get("PADAM_SOLANA_KEYPAIR")
    if not a.dry_run and not (wallet and keypair):
        print(t("нужны --arweave-wallet и --solana-keypair (или PADAM_ARWEAVE_WALLET / PADAM_SOLANA_KEYPAIR)",
                "--arweave-wallet and --solana-keypair are required (or PADAM_ARWEAVE_WALLET / PADAM_SOLANA_KEYPAIR)"))
        return 2
    from . import keyvault
    # 0.4.1: без защиты паролем ключи записей лежат в базе открыто, а шифротексты в Arweave вечны — у кого файл
    # базы, тот прочитает их навсегда. Поэтому настоящая заливка без protect-keys не идёт, пока владелец не
    # согласится явно (--allow-unprotected-keys). Пробный прогон (--dry-run) ничего не отправляет и не держится.
    # 0.4.5: в строгом профиле осознанного «без защиты» нет — флаг не действует.
    if not a.dry_run and not keyvault.is_enabled(m) and (config.STRICT or not a.allow_unprotected_keys):
        print(t("Отказ: ключи записей не защищены паролем. Что уйдёт в Arweave, останется там навсегда, а ключи к нему "
                "лежат в файле базы открыто — кто получит файл, прочитает всё. Сначала: padam protect-keys. "
                "Осознанно без защиты: --allow-unprotected-keys.",
                "Refused: record keys are not protected by a passphrase. What goes to Arweave stays there forever, and "
                "the keys to it sit in the database file in clear — whoever gets the file reads it all. First: padam "
                "protect-keys. Knowingly without protection: --allow-unprotected-keys."))
        return 2
    if keyvault.is_enabled(m):
        try:
            keyvault.unlock(m, _пароль(t("Пароль ключей записей: ", "Record-key passphrase: "))
                            if a.ask_passphrase else None)
        except keyvault.KeyVaultError as e:
            print(e); return 2
    save_dir = str(m.store.path) + ".l3"
    rep = anchor.run_l3(
        m, dry_run=a.dry_run, network=a.network, save_dir=save_dir,
        uploader=(lambda data, tags: anchor.turbo_upload(data, wallet, tags, a.turbo_sdk)) if wallet else None,
        anchorer=(lambda memo: anchor.solana_memo(memo, keypair, a.network)) if keypair else None,
        stamper=None if a.no_bitcoin else _ots_stamper())
    if getattr(a, "with_lora", None):
        import hashlib
        from pathlib import Path
        lora_path = Path(a.with_lora)
        if not lora_path.exists():
            print(t(f"Файл LoRA не найден: {lora_path}", f"LoRA file not found: {lora_path}"))
            return 2
        h = hashlib.sha256()
        with lora_path.open("rb") as lf:
            while True:
                chunk = lf.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        lora_sha256 = h.hexdigest()
        lora_meta = {
            "file": lora_path.name,
            "size_bytes": lora_path.stat().st_size,
            "sha256": lora_sha256,
            "arweave_upload_locked": True,
            "arweave_tx_id": None,
        }
        if os.environ.get("PADAM_ARWEAVE_LORA_UPLOAD") == "1" and not a.dry_run and wallet:
            lora_meta["arweave_upload_locked"] = False
            tx_id = anchor.turbo_upload(
                lora_path.read_bytes(),
                wallet,
                {"App-Name": "PADAM-Nocturne", "Content-Type": "application/octet-stream", "LoRA-SHA256": lora_sha256},
                a.turbo_sdk,
            )
            lora_meta["arweave_tx_id"] = tx_id
            if keypair:
                lora_meta["solana_memo_tx"] = anchor.solana_memo(
                    f"PADAM-LORA:{lora_sha256}:{tx_id}",
                    keypair,
                    a.network,
                )
        Path(save_dir).mkdir(parents=True, exist_ok=True)
        (Path(save_dir) / "lora_manifest.json").write_text(
            json.dumps(lora_meta, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        rep["lora"] = lora_meta
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    return 0


def _ots_stamper():
    from . import ots
    return lambda digest: ots.stamp(digest)


def cmd_l3_ots_upgrade(m: Memory, a) -> int:
    """Штампы OpenTimestamps «дозревают» за несколько часов: спросить календари о блоке Bitcoin."""
    from pathlib import Path
    from . import anchor, ots
    anchor.ensure_schema(m)
    итог = []
    for row in m.store.query("SELECT id, ots FROM l3_anchor WHERE ots IS NOT NULL ORDER BY created_at"):
        было = bytes(row["ots"])
        if ots.info(было)["bitcoin_blocks"]:
            итог.append({"anchor": row["id"], "bitcoin_blocks": ots.info(было)["bitcoin_blocks"]})
            continue
        стало, блоки = ots.upgrade(было)
        if стало != было:
            m.store.execute("UPDATE l3_anchor SET ots = ? WHERE id = ?", (стало, row["id"]))
            файл = Path(str(m.store.path) + ".l3") / f"{row['id']}.json.ots"
            if файл.parent.exists():
                atomic_file.write(файл, стало)
        итог.append({"anchor": row["id"], "bitcoin_blocks": блоки or t("ещё не вошёл в блок", "not in a block yet")})
    print(json.dumps(итог, ensure_ascii=False, indent=2))
    return 0


def cmd_alias(m: Memory, a) -> int:
    """Синонимы терминов: проект переименовали — поиск по новому имени находит и старые записи."""
    if a.action == "add" and a.term and a.alias:
        ok = m.add_alias(a.term, a.alias)
        print(t("Добавлено." if ok else "Не добавлено: пустое слово или то же самое.",
                "Added." if ok else "Not added: empty or the same word."))
        return 0 if ok else 1
    if a.action == "remove" and a.term and a.alias:
        ok = m.remove_alias(a.term, a.alias)
        print(t("Удалено." if ok else "Такой пары нет.", "Removed." if ok else "No such pair."))
        return 0 if ok else 1
    пары = m.aliases()
    if not пары:
        print(t("Синонимов нет.", "No aliases."))
    for term, alias in пары:
        print(f"{term}  ↔  {alias}")
    return 0


def cmd_trust_protected(m: Memory, a) -> int:
    """Показать записи о личности и предпочтениях без подписи; с --yes подписать текущий вид."""
    без = m.unsigned_protected()
    for з in без:
        print(f"{GREEN}{з['id']}{RESET}  [{з['kind']}]  {з['content']}")
    if not без:
        print(t("Все записи о вас подписаны.", "Every record about you is signed."))
        return 0
    if not a.yes:
        print(t(f"\nБез подписи: {len(без)}. Их внесли мимо PADAM. Проверьте; верные подпишет "
                "padam trust-protected --yes, неверные сотрёт padam forget <id>.",
                f"\nUnsigned: {len(без)}. They were written around PADAM. Check them; "
                "padam trust-protected --yes signs the right ones, padam forget <id> wipes a wrong one."))
        return 1
    print(t(f"Подписано: {m.trust_protected()}.", f"Signed: {m.trust_protected()}."))
    return 0


def cmd_legacy(m: Memory, a) -> int:
    """Завещание: делит парольную фразу ключей на доли Шамира или собирает её из долей."""
    from . import legacy
    if a.action == "split":
        фраза = os.environ.get("PADAM_KEY_PASSPHRASE") or _пароль(
            t("Фраза, которую разделить: ", "Passphrase to split: "), повтор=True)
        доли = legacy.split(фраза.encode("utf-8"), a.shares, a.threshold)
        print(t(f"Доли ({a.threshold} из {a.shares} открывают фразу; меньше — не дают о ней ничего).",
                f"Shares (any {a.threshold} of {a.shares} open the passphrase; fewer reveal nothing)."))
        print(t("Раздайте их разным людям и не храните вместе. PADAM их не сохраняет.",
                "Give them to different people and never keep them together. PADAM does not store them."))
        for д in доли:
            print(д)
        return 0
    доли = a.shares_in or [строка.strip() for строка in sys.stdin if строка.strip()]
    try:
        фраза = legacy.combine(доли).decode("utf-8")
    except (ValueError, UnicodeDecodeError) as e:
        print(t(f"Не собралось: {e}", f"Could not combine: {e}"), file=sys.stderr)
        return 1
    print(фраза)
    return 0


def cmd_panic(m: Memory, a) -> int:
    """Экстренное забвение. Необратимо, поэтому требует набрать фразу целиком."""
    ФРАЗА = "ERASE MY MEMORY"
    print(t("ВНИМАНИЕ. Будут уничтожены ключи всех записей: всё, что ушло в Arweave, станет шумом навсегда.",
            "WARNING. The keys of every record will be destroyed: whatever reached Arweave becomes noise forever."))
    if a.wipe_local:
        print(t("И локальная память: каждая запись и весь журнал будут затёрты.",
                "And the local memory: every record and the whole episode log will be wiped."))
    print(t(f"Это нельзя отменить. Чтобы продолжить, наберите: {ФРАЗА}",
            f"This cannot be undone. To continue, type: {ФРАЗА}"))
    if (a.confirm or input("> ").strip()) != ФРАЗА:
        print(t("Отменено: фраза не совпала.", "Cancelled: the phrase did not match."))
        return 1
    print(json.dumps(m.panic(wipe_local=a.wipe_local), ensure_ascii=False))
    return 0


def _человек_рядом() -> bool:
    """Ввод идёт с настоящей клавиатуры. На Windows пустое устройство NUL тоже отвечает isatty(), и вопрос висел бы вечно."""
    try:
        if not (sys.stdin and sys.stdin.isatty()):
            return False
        if os.name != "nt":
            return True
        import ctypes
        import msvcrt
        режим = ctypes.c_ulong()
        k32 = ctypes.WinDLL("kernel32")
        k32.GetConsoleMode.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        return bool(k32.GetConsoleMode(msvcrt.get_osfhandle(sys.stdin.fileno()), ctypes.byref(режим)))
    except (OSError, ValueError, AttributeError):
        return False


def _пароль(подсказка: str, повтор: bool = False) -> str:
    import getpass
    if not _человек_рядом():      # без человека за клавиатурой getpass на Windows ждал бы вечно
        raise SystemExit(t("Пароль вводит человек в терминале. Для запуска без него задайте PADAM_KEY_PASSPHRASE.",
                           "A person types the passphrase in a terminal. To run without one, set PADAM_KEY_PASSPHRASE."))
    п = getpass.getpass(подсказка)
    if повтор and getpass.getpass(t("Ещё раз: ", "Once more: ")) != п:
        raise SystemExit(t("пароли не совпали", "passphrases do not match"))
    if not п.strip():
        raise SystemExit(t("пустой пароль не годится", "an empty passphrase is not accepted"))
    return п


def cmd_protect_keys(m: Memory, a) -> int:
    """Защитить ключи записей паролем: включить хранилище и завернуть открытые ключи."""
    from . import keyvault
    import os
    уже = keyvault.is_enabled(m)
    п = os.environ.get(keyvault.ENV) or _пароль(t("Пароль для ключей записей: ", "Passphrase for record keys: "),
                                                повтор=not уже)
    try:
        итог = keyvault.protect_existing(m, п)
    except keyvault.WrongPassphrase as e:
        print(e); return 1
    print(t(f"Защита ключей включена: завёрнуто {итог['wrapped']}, открытых осталось {итог['plain_left']}.",
            f"Key protection is on: {итог['wrapped']} wrapped, {итог['plain_left']} left unwrapped."))
    if keyvault.old_vaults(m) and sys.stdin.isatty():
        try:
            n = keyvault.adopt_old(m, _пароль(t("Прежний пароль (он закрывает ключи из восстановленной копии): ",
                                               "Earlier passphrase (it closes the keys from the restored backup): ")))
        except keyvault.WrongPassphrase as e:
            print(e); return 1
        print(t(f"Ключей перенесено под нынешний пароль: {n}.", f"Keys moved to the current passphrase: {n}."))
    print(f"{DIM}" + t("Пароль не хранится нигде. Без него ключи записей не открыть — "
                       "ни вам, ни нам. Запишите его там, где храните важное.",
                       "The passphrase is stored nowhere. Without it the record keys cannot be opened — "
                       "not by you, not by us. Keep it where you keep important things.") + f"{RESET}")
    return 0


def cmd_rekey(m: Memory, a) -> int:
    """Сменить пароль ключей записей."""
    from . import keyvault
    if not keyvault.is_enabled(m):
        print(t("Защита паролем не включена — сначала protect-keys.",
                "Passphrase protection is not enabled — run protect-keys first.")); return 1
    try:
        n = keyvault.rekey(m, _пароль(t("Текущий пароль: ", "Current passphrase: ")),
                           _пароль(t("Новый пароль: ", "New passphrase: "), повтор=True))
    except keyvault.WrongPassphrase as e:
        print(e); return 1
    print(t(f"Пароль сменён: перезавёрнуто ключей — {n}.", f"Passphrase changed: {n} keys re-wrapped."))
    return 0


def cmd_l3_verify(m: Memory, a) -> int:
    """Независимая проверка закрепления: Arweave + заметка в Solana, без доверия к базе."""
    from . import anchor
    anchor.ensure_schema(m)
    row = m.store.one("SELECT * FROM l3_anchor ORDER BY created_at DESC LIMIT 1") if not a.anchor else         m.store.one("SELECT * FROM l3_anchor WHERE id = ?", (a.anchor,))
    if not row:
        print(t("закреплений нет", "no anchors yet")); return 1
    import hashlib
    from pathlib import Path
    memo = anchor.read_memo(row["solana_sig"], row["network"])
    remote = anchor.fetch_arweave(row["arweave_tx"])
    local_path = Path(str(m.store.path) + ".l3") / f"{row['id']}.json"
    local = local_path.read_bytes() if local_path.exists() else None
    payload = remote or local
    if payload is None:
        print(json.dumps({"ok": None,
                          "status": t("ждёт шлюза Arweave, локальной копии нет",
                                      "waiting for the Arweave gateway, no local copy"),
                          "memo_in_chain": memo}, ensure_ascii=False, indent=2))
        return 3
    v = anchor.verify_bundle(payload, memo)
    v.update(arweave_tx=row["arweave_tx"], solana_sig=row["solana_sig"], network=row["network"],
             source="arweave" if remote else t("локальная копия (шлюз ещё не разнёс)",
                                               "local copy (the gateway has not propagated it yet)"),
             sha256_matches_db=hashlib.sha256(payload).hexdigest() == row["bundle_sha256"])
    v["ok"] = bool(v["ok"] and v["sha256_matches_db"])
    if row["ots"] is not None:                 # второй свидетель: штамп Bitcoin (OpenTimestamps)
        try:
            from . import ots
            о = ots.info(bytes(row["ots"]))
            v["bitcoin_ots"] = {"matches_bundle": ots.matches(bytes(row["ots"]), payload),
                                "bitcoin_blocks": о["bitcoin_blocks"], "pending_calendars": о["pending"],
                                "unverified_metadata": True, "bitcoin_proof_verified": False}
        except Exception as e:
            v["bitcoin_ots"] = {"error": f"{type(e).__name__}: {e}"}
    print(json.dumps(v, ensure_ascii=False, indent=2))
    return 0 if v["ok"] else 1


def _safe_stdout() -> None:
    """Консоль Windows по умолчанию в cp1251/cp866: знак «×» из --explain и
    кириллица в выводе роняли команду UnicodeEncodeError (найдено 08.10.2026
    при установке с нуля). Пишем в UTF-8, а чего консоль не знает — заменяем."""
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


# 15.12.2026: «нет такого файла», «это не JSON», «нет такой записи» — ошибка ввода, а не программы. Раньше человек видел
# внутренности Python на полстраницы; теперь одна строка и код 1. Полный след — с PADAM_DEBUG=1.
ОШИБКИ_ЧЕЛОВЕКА = (OSError, ValueError, KeyError, LookupError, RuntimeError, EOFError, sqlite3.Error, zipfile.BadZipFile)


def _понятная_ошибка(e: BaseException) -> int:
    if os.environ.get("PADAM_DEBUG") == "1":
        raise e
    if isinstance(e, json.JSONDecodeError):
        текст = t(f"это не файл JSON (строка {e.lineno}, знак {e.colno})", f"this is not a JSON file (line {e.lineno}, column {e.colno})")
    elif isinstance(e, UnicodeDecodeError):
        текст = t("файл не в кодировке UTF-8 — это не текстовый файл нужного вида", "the file is not UTF-8 text — not the kind of file this command reads")
    elif isinstance(e, FileNotFoundError):
        текст = t(f"файл не найден: {e.filename}", f"file not found: {e.filename}") if e.filename else str(e)
    elif isinstance(e, FileExistsError):
        текст = t(f"на этом месте уже есть файл: {e.filename}", f"a file already exists there: {e.filename}") if e.filename else str(e)
    elif isinstance(e, KeyError):
        текст = str(e.args[0]) if e.args else str(e)
    elif isinstance(e, sqlite3.OperationalError) and "readonly" in str(e):
        текст = t("база открыта только для чтения: снимите запрет записи с её файла и папки",
                  "the database is read-only: allow writing to its file and folder")
    elif isinstance(e, sqlite3.OperationalError) and "unable to open" in str(e):
        текст = t("база не открывается: проверьте, что путь ведёт к файлу, а не к папке, и что он не длиннее 250 знаков",
                  "the database cannot be opened: check that the path leads to a file, not a folder, and is shorter than 250 characters")
    elif isinstance(e, EOFError):
        текст = t("команда ждёт ответа человека — запустите её в терминале", "this command waits for an answer — run it in a terminal")
    else:
        текст = str(e) or type(e).__name__
    print(t("Ошибка: ", "Error: ") + текст, file=sys.stderr)
    return 1


def _отложить_испорченную(a):
    """База не открывается. `padam restore <копия>` откладывает её рядом и восстанавливает копию; остальным — что делать."""
    from pathlib import Path
    from . import config as _cfg
    база = Path(a.db) if a.db else Path(_cfg.DB_PATH)
    копия = str(getattr(a, "id", "") or "")
    if getattr(a, "cmd", "") != "restore" and not копия.lower().endswith(".padambak"):
        print(t(f"База повреждена и не открывается: {база}. Файл не тронут. Восстановить копию: `padam restore <файл.padambak>`; "
                f"копии лежат в {база.parent / 'backups_321' / база.stem}",
                f"The database is damaged and cannot be opened: {база}. The file was not touched. Restore a backup: "
                f"`padam restore <file.padambak>`; backups are in {база.parent / 'backups_321' / база.stem}"), file=sys.stderr)
        return None
    if not Path(копия).is_file():
        print(t(f"файл резервной копии не найден: {копия}", f"backup file not found: {копия}"), file=sys.stderr)
        return None
    from datetime import datetime, timezone
    метка = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for хвост in ("", "-wal", "-shm"):
        файл = база.with_name(база.name + хвост)
        if файл.exists():
            os.replace(файл, база.with_name(f"{база.name}.damaged_{метка}{хвост}"))
    print(t(f"Повреждённая база сохранена рядом: {база.name}.damaged_{метка}", f"The damaged database is kept next to it: {база.name}.damaged_{метка}"))
    return база


def main(argv=None) -> int:
    _safe_stdout()
    from . import __version__ as _ver
    from .terms_gate import PRICES_URL
    p = _Разбор(prog="padam", description=t(__doc__, DOC_EN),
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog=t("Для себя, учёбы, некоммерческих академических исследований и исследований безопасности — бесплатно. Компании, клиенты и оплачиваемая работа — "
                                         f"по коммерческой лицензии, от $49 в месяц:\n{PRICES_URL}",
                                         "Free for yourself, study, non-commercial academic research and security research. Companies, clients and paid work need a "
                                         f"Commercial License, from $49 a month:\n{PRICES_URL}"))
    p.add_argument("--version", action="version", version=f"padam-nocturne {_ver} · local agent memory · github.com/MaksimGalatin/padam-nocturne")
    # Тот же пользователь, что у MCP-сервера и API: иначе `padam review` не видит записей агента.
    p.add_argument("--user", default=os.environ.get("PADAM_USER", "default"))
    p.add_argument("--db", default=None, help=t("путь к файлу базы", "path to the database file"))
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("remember", help=t("запомнить", "store a memory"))
    s.add_argument("text")
    s.add_argument("--kind", choices=config.KINDS, default=None)
    s.add_argument("--importance", type=float, default=0.5)
    s.add_argument("--scope", default="global")
    s.add_argument("--agent", default=None, help=t("идентификатор агента", "agent identifier"))
    s.set_defaults(fn=cmd_remember)

    s = sub.add_parser("recall", help=t("вспомнить", "recall by meaning, words and identifiers"))
    s.add_argument("query")
    s.add_argument("--kind", choices=config.KINDS, default=None)
    s.add_argument("--limit", type=int, default=5)
    s.add_argument("--scope", default="global")
    s.add_argument("--agent", default=None, help=t("фильтр по агенту", "filter by agent"))
    s.add_argument("--explain", action="store_true", help=t("показать разбор оценки", "show how the score was built"))
    s.set_defaults(fn=cmd_recall)

    s = sub.add_parser("log", help=t("записать в буфер", "add to the episode buffer"))
    s.add_argument("text")
    s.add_argument("--priority", type=float, default=1.0)
    s.add_argument("--scope", default="global")
    s.set_defaults(fn=cmd_log)

    s = sub.add_parser("sleep", help=t("цикл консолидации", "run the NOCTURNE consolidation cycle"))
    s.add_argument("--batch", type=int, default=256)
    s.add_argument("--dry-run", action="store_true")
    s.set_defaults(fn=cmd_sleep)

    s = sub.add_parser("stats", help=t("состояние памяти", "memory state"))
    s.set_defaults(fn=cmd_stats)

    s = sub.add_parser("backup", help=t("согласованная резервная копия памяти (с шифрованием и SHA-256)",
                                        "consistent backup of memory (with optional encryption and SHA-256)"))
    s.add_argument("path")
    s.add_argument("-p", "--passphrase", default=None, help=t("пароль для шифрования AES-256-GCM", "passphrase for AES-256-GCM archive"))
    s.add_argument("--encrypt", action="store_true", help=t("создать зашифрованный архив", "create encrypted archive"))
    s.set_defaults(fn=cmd_backup)



    s = sub.add_parser("doctor", help=t("состояние безопасности и целостности одним отчётом",
                                        "security and integrity state in one report"))
    s.add_argument("--fix", action="store_true", help=t("создать снапшот и безопасно исправить дефекты",
                                                      "create snapshot and safely repair defects"))
    s.add_argument("--json", action="store_true", help=t("вывести глубокий аудит в JSON", "print deep audit as JSON"))
    s.set_defaults(fn=cmd_doctor)

    s = sub.add_parser("health-report", help=t("сводный отчёт здоровья БД, WAL и цепей аудита",
                                               "consolidated DB, WAL and audit-chain health report"))
    s.add_argument("--truncate-wal", action="store_true", help=t("сбросить и ужать журнал WAL", "checkpoint and truncate WAL"))
    s.add_argument("--json", action="store_true", help=t("вывести в JSON", "print as JSON"))
    s.set_defaults(fn=cmd_health_report)

    s = sub.add_parser("recovery-code", help=t("код для открытия копии на другом компьютере", "the code that opens a backup on another computer"))
    s.set_defaults(fn=cmd_recovery_code)
    s = sub.add_parser("restore-drill", help=t("учение восстановления: копия → восстановление во временный файл → сверка",
                                               "restore drill: backup → restore to a temp file → verify"))
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_restore_drill)

    s = sub.add_parser("latency", help=t("задержки MCP-инструментов за день (p50/p95)", "MCP tool latency for a day (p50/p95)"))
    s.add_argument("--day", default=None)
    s.set_defaults(fn=cmd_latency)

    s = sub.add_parser("plugin", help=t("плагины: list | approve <имя> | revoke <имя> | run <плагин.инструмент>",
                                        "plugins: list | approve <name> | revoke <name> | run <plugin.tool>"))
    s.add_argument("op", choices=["list", "approve", "revoke", "run"])
    s.add_argument("name", nargs="?", default="")
    s.add_argument("--args", default="{}")
    s.set_defaults(fn=cmd_plugin)

    s = sub.add_parser("privacy-inventory", help=t("опись личных данных: что и где хранится", "personal data inventory"))
    s.set_defaults(fn=cmd_privacy_inventory)

    s = sub.add_parser("timeline", help=t("история версий записи", "version history of a record"))
    s.add_argument("id")
    s.set_defaults(fn=cmd_timeline)

    s = sub.add_parser("export", help=t("выгрузить всю память в JSON", "export the whole memory as JSON"))
    s.add_argument("--out", default=None, help=t("файл (по умолчанию на экран)", "file (default: print)"))
    s.add_argument("--scope", default=None)
    s.add_argument("--active-only", action="store_true")
    s.set_defaults(fn=cmd_export)

    s = sub.add_parser("export-md", help=t("выгрузить действующую память в папку Markdown / Obsidian",
                                           "export active memory to a Markdown / Obsidian folder"))
    s.add_argument("dir", help=t("папка назначения", "destination folder"))
    s.add_argument("--scope", default=None)
    s.set_defaults(fn=cmd_export_md)

    s = sub.add_parser("import", help=t("загрузить выгрузку обратно (или внешний формат с --format)",
                                        "load an export back (or external format with --format)"))
    s.add_argument("file")
    s.add_argument("--overwrite", action="store_true")
    s.add_argument("--restore-forgotten", action="store_true", help="owner only: bring back records that were forgotten")
    s.add_argument("--format", choices=["padam", "auto", "chatgpt", "claude", "markdown", "obsidian", "mem0"],
                   default="padam", help=t("формат источника", "source format"))
    s.add_argument("--scope", default="global")
    s.set_defaults(fn=cmd_import)

    s = sub.add_parser("import-ext", help=t("импорт чужой памяти (ChatGPT, Claude, Markdown/Obsidian, mem0) с проверкой",
                                            "import external memory (ChatGPT, Claude, Markdown/Obsidian, mem0) with review"))
    s.add_argument("source", help=t("файл или папка", "file or folder"))
    s.add_argument("--format", choices=["auto", "chatgpt", "claude", "markdown", "obsidian", "mem0"], default="auto")
    s.add_argument("--scope", default="global")
    s.set_defaults(fn=cmd_import_ext)

    s = sub.add_parser("confirm", help=t("запись оказалась верной", "a record proved correct"))
    s.add_argument("id")
    s.set_defaults(fn=cmd_confirm)

    s = sub.add_parser("refute", help=t("запись оказалась неверной", "a record proved wrong"))
    s.add_argument("id")
    s.add_argument("--drop", type=float, default=0.3)
    s.set_defaults(fn=cmd_refute)

    s = sub.add_parser("serve", help=t("запустить MCP-сервер (stdio или локальный Streamable HTTP с --http)",
                                       "start the MCP server (stdio or local Streamable HTTP with --http)"))
    s.add_argument("--http", action="store_true", help=t("локальный Streamable HTTP (127.0.0.1, с токеном)",
                                                         "local Streamable HTTP (127.0.0.1, token required)"))
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8079)
    s.add_argument("--token", default=None)
    s.set_defaults(fn=lambda m, a: __import__("padam.mcp_server", fromlist=["main"]).main(
        (["--http", "--host", a.host, "--port", str(a.port)] + (["--token", a.token] if a.token else []))
        if a.http else [],
        memory=m,
    ))

    s = sub.add_parser("api", help=t("запустить REST API", "start the REST API"))
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8077)
    s.add_argument("--token", default=None)
    s.add_argument("--ui", action="store_true")
    s.set_defaults(fn=lambda m, a: __import__("padam.api", fromlist=["main"])
                   .main(["--host", a.host, "--port", str(a.port)]
                         + (["--ui"] if a.ui else [])
                         + (["--token", a.token] if a.token else []), memory=m))

    s = sub.add_parser("l3", help=t("закрепить память: Arweave + корень Меркла в Solana",
                                    "anchor memory: Arweave + Merkle root on Solana"))
    s.add_argument("--network", choices=["devnet", "mainnet"], default="devnet")
    s.add_argument("--arweave-wallet", default=None)
    s.add_argument("--solana-keypair", default=None)
    s.add_argument("--turbo-sdk", default=None, help=t("каталог node_modules с @ardrive/turbo-sdk",
                                                       "node_modules directory with @ardrive/turbo-sdk"))
    s.add_argument("--dry-run", action="store_true")
    s.add_argument("--ask-passphrase", action="store_true",
                   help=t("спросить пароль ключей записей в консоли (иначе PADAM_KEY_PASSPHRASE)",
                          "ask for the record-key passphrase in the console (otherwise PADAM_KEY_PASSPHRASE)"))
    s.add_argument("--allow-unprotected-keys", action="store_true",
                   help=t("заливать, хотя ключи записей не защищены паролем (не советуем)",
                          "anchor although record keys are not protected by a passphrase (not advised)"))
    s.add_argument("--no-bitcoin", action="store_true",
                   help=t("не штамповать пакет в Bitcoin через OpenTimestamps (бесплатно; по умолчанию штампуется)",
                          "do not timestamp the bundle in Bitcoin via OpenTimestamps (free; on by default)"))
    s.add_argument("--with-lora", default=None,
                   help=t("путь к .safetensors LoRA-адаптеру (локально якорит SHA-256; Arweave выключен)",
                          "path to .safetensors LoRA adapter (anchors SHA-256 locally; Arweave upload locked)"))
    s.set_defaults(fn=cmd_l3)

    s = sub.add_parser("l3-ots-upgrade", help=t("штампы Bitcoin: спросить календари о номере блока",
                                                "Bitcoin timestamps: ask the calendars for the block height"))
    s.set_defaults(fn=cmd_l3_ots_upgrade)

    s = sub.add_parser("protect-keys", help=t("защитить ключи записей паролем (и завернуть уже созданные)",
                                              "protect record keys with a passphrase (and wrap existing ones)"))
    s.set_defaults(fn=cmd_protect_keys)

    s = sub.add_parser("rekey", help=t("сменить пароль ключей записей", "change the record-key passphrase"))
    s.set_defaults(fn=cmd_rekey)

    s = sub.add_parser("l3-verify", help=t("проверить закрепление по Arweave и Solana",
                                           "verify an anchor against Arweave and Solana"))
    s.add_argument("--anchor", default=None)
    s.set_defaults(fn=cmd_l3_verify)

    s = sub.add_parser("verify-receipt", help=t("проверить квитанцию забвения из файла .json", "check a forget receipt from a .json file"))
    s.add_argument("file")
    s.add_argument("--text-file", default=None, help=t("файл с текстом, который был стёрт: сверить с квитанцией", "file with the text that was erased: compare it with the receipt"))
    s.add_argument("--salt", default=None, help=t("соль, если её нет в файле квитанции", "the salt, if the receipt file does not hold it"))
    s.add_argument("--key", default=None, help=t("открытый ключ, которому вы доверяете", "the public key you trust"))
    s.add_argument("--strict", action="store_true", help=t("отклонять частичные доказательства без полного пошагового перехода", "reject partial proofs without full step-by-step transition verification"))
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_verify_receipt)

    s = sub.add_parser("forget", help=t("отозвать запись", "revoke a record"))
    s.add_argument("id")
    s.add_argument("--with-derived", action="store_true",
                   help=t("стереть и выводы, сделанные из записи", "also wipe conclusions drawn from the record"))
    s.add_argument("--receipt", default=None,
                   help=t("сохранить квитанцию удаления (.json или .html)", "save a deletion receipt (.json or .html)"))
    s.set_defaults(fn=cmd_forget)

    s = sub.add_parser("alias", help=t("синонимы терминов для поиска", "term aliases for search"))
    s.add_argument("action", choices=["add", "remove", "list"], nargs="?", default="list")
    s.add_argument("term", nargs="?")
    s.add_argument("alias", nargs="?")
    s.set_defaults(fn=cmd_alias)

    s = sub.add_parser("trust-protected", help=t("проверить подписи записей о вас", "check signatures of records about you"))
    s.add_argument("--yes", action="store_true", help=t("подписать текущий вид", "sign them as they are"))
    s.set_defaults(fn=cmd_trust_protected)

    s = sub.add_parser("legacy", help=t("завещание: доли Шамира для фразы ключей",
                                        "legacy: Shamir shares of the key passphrase"))
    s.add_argument("action", choices=["split", "combine"])
    s.add_argument("--shares", type=int, default=5)
    s.add_argument("--threshold", type=int, default=3)
    s.add_argument("shares_in", nargs="*", help=t("доли для combine (или по строке на stdin)",
                                                  "shares for combine (or one per line on stdin)"))
    s.set_defaults(fn=cmd_legacy)

    s = sub.add_parser("panic", help=t("экстренное забвение: уничтожить ключи (необратимо)",
                                       "emergency forgetting: destroy the keys (irreversible)"))
    s.add_argument("--wipe-local", action="store_true",
                   help=t("стереть и локальную память", "wipe the local memory too"))
    s.add_argument("--confirm", default=None, help=t("фраза подтверждения без ввода", "confirmation phrase, non-interactive"))
    s.set_defaults(fn=cmd_panic)

    s = sub.add_parser("review", help=t("записи агента, ждущие решения владельца", "agent writes waiting for the owner"))
    s.set_defaults(fn=cmd_review)

    s = sub.add_parser("approve", help=t("принять запись с проверки", "accept a held record"))
    s.add_argument("id")
    s.set_defaults(fn=cmd_approve)

    s = sub.add_parser("reject", help=t("отклонить запись с проверки", "reject a held record"))
    s.add_argument("id")
    s.set_defaults(fn=cmd_reject)

    def _dispatch_restore(m: Memory, a) -> int:
        from pathlib import Path as _P
        target = getattr(a, "id", "")
        if (
            getattr(a, "backup", False)
            or getattr(a, "passphrase", None) is not None
            or getattr(a, "to", None) is not None
            or target.lower().endswith(".padambak")
            or _P(target).is_file()
        ):
            return cmd_restore_backup(m, a)
        return cmd_restore(m, a)

    s = sub.add_parser("restore", help=t("вернуть запись из архива или восстановить из .padambak",
                                         "restore a record from archive or a .padambak backup"))
    s.add_argument("id")
    s.add_argument("-p", "--passphrase", default=None, help=t("пароль от резервной копии .padambak", "backup decryption passphrase"))
    s.add_argument("--to", default=None, help=t("путь целевой базы (по умолчанию текущая)", "target DB path (default: current DB)"))
    s.add_argument("--backup", action="store_true", help=t("принудительно считать аргумент файлом копии", "treat argument as backup file"))
    s.set_defaults(fn=_dispatch_restore)

    s = sub.add_parser("viewer", help=t("память в браузере: шкала, «забыть», решения, память на дату",
                                        "memory in the browser: timeline, forget, review, memory as of a date"))
    s.add_argument("--port", type=int, default=8078)
    s.add_argument("--no-open", action="store_true", help=t("не открывать браузер", "do not open a browser"))
    s.set_defaults(fn=cmd_viewer)

    s = sub.add_parser("studio", help=t("приложение PADAM Studio в браузере (10 экранов, 4 языка, граф, L3, доктор)",
                                        "PADAM Studio app in the browser (10 screens, 4 languages, graph, L3, doctor)"))
    s.add_argument("--port", type=int, default=8078)
    s.add_argument("--no-open", action="store_true", help=t("не открывать браузер", "do not open a browser"))
    s.set_defaults(fn=cmd_studio)

    s = sub.add_parser("desktop", help=t("настольное окно центра памяти и ярлык запуска (без встроенного Chromium)",
                                         "desktop memory center window and launcher shortcut (no bundled Chromium)"))
    s.add_argument("--port", type=int, default=0)
    s.add_argument("--self-test", action="store_true")
    s.add_argument("--create-shortcut", default=None, help=t("создать ярлык запуска в папке", "create launcher shortcut in folder"))
    s.set_defaults(fn=lambda m, a: (
        __import__("padam.desktop", fromlist=["create_launcher_shortcut", "run_desktop_gui"]).main(
            ["--create-shortcut", a.create_shortcut]
        ) if a.create_shortcut else
        __import__("padam.desktop", fromlist=["run_desktop_gui"]).run_desktop_gui(
            m, port=a.port, self_test=a.self_test
        )
    ))

    s = sub.add_parser("demo", help=t("создать отдельную демо-память с примерами (не трогает основную базу)",
                                      "create a standalone demo memory database with examples (leaves main DB untouched)"))
    s.add_argument("--out", default=None, help=t("путь к файлу демо-базы (по умолчанию ~/.padam/demo.db)",
                                                 "path to demo database file (default: ~/.padam/demo.db)"))
    s.add_argument("--studio", action="store_true", help=t("сразу открыть демо-память в PADAM Studio",
                                                           "immediately open the demo memory in PADAM Studio"))
    s.add_argument("--port", type=int, default=8078)
    s.add_argument("--no-open", action="store_true", help=t("не открывать браузер", "do not open a browser"))
    s.set_defaults(fn=cmd_demo)

    s = sub.add_parser("reindex", help=t("пересчитать векторы после смены модели",
                                         "recompute vectors after changing the embedding model"))
    s.add_argument("--limit", type=int, default=None)
    s.set_defaults(fn=cmd_reindex)

    s = sub.add_parser("profile", help=t("сводка профиля человека (подписанные identity и preference)",
                                         "user profile summary (owner-signed identity and preferences)"))
    s.add_argument("--scope", default="global")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_profile)

    s = sub.add_parser("audit", help=t("журнал действий с памятью (audit_log)",
                                       "memory action audit log (audit_log)"))
    s.add_argument("--limit", type=int, default=50)
    s.add_argument("--action", default=None)
    s.add_argument("--agent", default=None)
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_audit)

    s = sub.add_parser("rem", help=t("запустить цикл активного REM-сна (связи, дубликаты, локальные инсайты)",
                                     "run Active REM Sleep consolidation (links, duplicates, local insights)"))
    s.add_argument("--scope", default=None)
    s.add_argument("--dry-run", action="store_true")
    s.add_argument("--max-insights", type=int, default=4)
    s.add_argument("--ollama-url", default=None)
    s.add_argument("--model", default=None)
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_rem)

    s = sub.add_parser("snapshot", help=t("когнитивные снапшоты памяти (Git для Разума)",
                                          "cognitive memory snapshots (Git for Mind)"))
    s.add_argument("--name", default=None)
    s.add_argument("--scope", default=None)
    s.add_argument("--note", default="")
    s.add_argument("--list", dest="list_only", action="store_true")
    s.add_argument("--limit", type=int, default=20)
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_snapshot)

    s = sub.add_parser("rollback", help=t("откатить память к снапшоту или дате as_of",
                                          "roll back memory to a snapshot or as_of timestamp"))
    s.add_argument("--snapshot-id", default=None)
    s.add_argument("--as-of", default=None)
    s.add_argument("--scope", default=None)
    s.add_argument("--reason", default="")
    s.add_argument("--dry-run", action="store_true")
    s.add_argument("--soft", action="store_true")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_rollback)

    s = sub.add_parser("dlp-stats", help=t("статистика локального DLP-сейфа секретов",
                                           "local DLP Zero-Leak vault statistics"))
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_dlp_stats)

    s = sub.add_parser("dlp-proxy", help=t("локальный прокси: убирает секреты из запросов к моделям до отправки",
                                           "local proxy: removes secrets from model requests before they are sent"))
    s.add_argument("--upstream", default="", help=t("адрес API модели; без него прокси только очищает текст",
                                                     "model API address; without it the proxy only cleans the text"))
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8791)
    s.add_argument("--token", default="")
    s.set_defaults(fn=cmd_dlp_proxy)

    s = sub.add_parser("seal-status", help=t("статус аппаратной печати БД (PADAMHW1: FIDO2/DPAPI)",
                                             "hardware seal status for the DB (PADAMHW1: FIDO2/DPAPI)"))
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_seal_status)

    s = sub.add_parser("seal", help=t("запечатать базу данных аппаратной печатью (DPAPI / Windows Hello WebAuthn)",
                                      "seal the database with hardware protection (DPAPI / Windows Hello WebAuthn)"))
    s.add_argument("--mode", default="dpapi", choices=("dpapi", "webauthn", "webauthn+dpapi"))
    s.add_argument("--rp-id", default="padam.local")
    s.add_argument("--insecure-test-token", action="store_true")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_seal)

    s = sub.add_parser("unseal", help=t("распечатать базу данных с аппаратной проверки (DPAPI / WebAuthn)",
                                        "unseal a hardware-sealed database (DPAPI / WebAuthn)"))
    s.add_argument("--webauthn", action="store_true")
    s.add_argument("--insecure-test-token", action="store_true")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_unseal)

    scb = sub.add_parser("cube", help=t("переносимый подписанный пакет памяти MemCube",
                                        "portable signed encrypted MemCube package"))
    cbsub = scb.add_subparsers(dest="cube_cmd", required=True)
    cbe = cbsub.add_parser("export", help=t("экспортировать scope в MemCube", "export scope to MemCube"))
    cbe.add_argument("scope")
    cbe.add_argument("--out", required=True)
    cbe.add_argument("--passphrase", default=None)
    cbe.add_argument("--ttl", type=int, default=None)
    cbe.add_argument("--recipient-pub", default=None)
    cbe.set_defaults(fn=cmd_cube)
    cbi = cbsub.add_parser("import", help=t("импортировать MemCube", "import MemCube"))
    cbi.add_argument("file")
    cbi.add_argument("--passphrase", default=None)
    cbi.add_argument("--trust-author", default="")
    cbi.add_argument("--scope", default=None)
    cbi.add_argument("--recipient-key", action="store_true")
    cbi.set_defaults(fn=cmd_cube)

    ssk = sub.add_parser("skills", help=t("процедурная память (экспорт в SKILL.md / CLAUDE.md)",
                                          "procedural memory (export to SKILL.md / CLAUDE.md)"))
    sksub = ssk.add_subparsers(dest="skills_cmd", required=True)
    ske = sksub.add_parser("export", help=t("экспортировать одобренные навыки", "export approved skills"))
    ske.add_argument("--scope", default=None)
    ske.add_argument("--format", default="skill", choices=("skill", "claude"))
    ske.add_argument("--out", default=None)
    ske.set_defaults(fn=cmd_skills)

    so = sub.add_parser("sync-obsidian", help=t("двусторонняя синхронизация с Markdown / Obsidian",
                                              "two-way sync with Markdown / Obsidian vault"))
    so.add_argument("vault_dir")
    so.add_argument("--scope", default=None)
    so.add_argument("--direction", default="both", choices=("both", "export", "import"))
    so.add_argument("--owner", action="store_true")
    so.add_argument("--json", action="store_true")
    so.add_argument("--watch", action="store_true",
                    help=t("следить за папкой и памятью и сверять при каждом изменении",
                           "keep watching the vault and the memory, sync on every change"))
    so.add_argument("--interval", type=float, default=2.0)
    so.set_defaults(fn=cmd_sync_obsidian)
    ig = sub.add_parser("ingest", help=t("память по документам: PDF, DOCX, HTML, Markdown, текст, код",
                                         "document memory: PDF, DOCX, HTML, Markdown, text, code"))
    ig.add_argument("path")
    ig.add_argument("--collection", default=None)
    ig.add_argument("--max-file-mb", type=float, default=50.0)
    ig.add_argument("--dry-run", action="store_true")
    ig.add_argument("--prune", action="store_true",
                    help=t("затереть куски файлов, пропавших из папки", "erase chunks of files gone from the folder"))
    ig.add_argument("--hold-all", action="store_true",
                    help=t("чужая папка: каждый кусок ждёт вашего решения", "untrusted folder: every chunk waits for your review"))
    ig.add_argument("--json", action="store_true")
    ig.set_defaults(fn=cmd_ingest)
    igs = sub.add_parser("ingest-status", help=t("коллекции документов", "document collections"))
    igs.add_argument("--collection", default=None)
    igs.set_defaults(fn=cmd_ingest_status)
    ps = sub.add_parser("pay-sign", help=t("подписать инвойс для платёжного шлюза агента",
                                           "sign an invoice for the agent payment gate"))
    ps.add_argument("--destination", required=True)
    ps.add_argument("--amount", required=True, type=int, help=t("в мельчайших единицах", "in base units"))
    ps.add_argument("--mint", default="")
    ps.add_argument("--task", required=True)
    ps.add_argument("--ttl", type=int, default=600)
    ps.add_argument("--invoice-id", default=None)
    ps.set_defaults(fn=cmd_pay_sign)
    pc = sub.add_parser("pay-check", help=t("проверить транзакцию агента платёжным шлюзом",
                                            "check an agent transaction with the payment gate"))
    pc.add_argument("--tx", required=True, help=t("base64 или файл", "base64 or a file"))
    pc.add_argument("--invoice", required=True)
    pc.add_argument("--payer", required=True)
    pc.add_argument("--policy", default=None,
                    help=t("только подписанная ключом владельца политика; под PADAM_STRICT не принимается",
                           "only a policy sealed with the owner's key; refused under PADAM_STRICT"))
    pc.set_defaults(fn=cmd_pay_check)
    pst = sub.add_parser("pay-settle", help=t("закрыть резерв платёжного шлюза", "settle a payment gate reservation"))
    pst.add_argument("reservation_id")
    pst.add_argument("--failed", action="store_true")
    pst.add_argument("--owner-checked-chain", action="store_true",
                     help=t("с --failed: владелец проверил в сети, что транзакция не прошла",
                            "with --failed: the owner checked on chain that the transaction did not land"))
    pst.add_argument("--reason", default="")
    pst.set_defaults(fn=cmd_pay_settle)

    sa = sub.add_parser("access", help=t("права приложений/агентов и журнал доступа",
                                         "app/agent access control and audit log"))
    asub = sa.add_subparsers(dest="access_cmd", required=True)
    al = asub.add_parser("list", help=t("список политик", "list access policies"))
    al.set_defaults(fn=cmd_access)
    aset = asub.add_parser("set", help=t("задать статус/ограничения клиента", "set client status/limits"))
    aset.add_argument("client_id")
    aset.add_argument("--status", default="allow", choices=("allow", "pause", "revoke"))
    aset.add_argument("--scopes", default=None)
    aset.add_argument("--tools", default=None)
    aset.add_argument("--note", default="")
    aset.set_defaults(fn=cmd_access)
    aev = asub.add_parser("events", help=t("журнал решений доступа", "access decision log"))
    aev.add_argument("--client-id", default=None)
    aev.add_argument("--limit", type=int, default=50)
    aev.set_defaults(fn=cmd_access)
    av = asub.add_parser("verify", help=t("проверить целостность цепочки журнала", "verify audit hash chain"))
    av.set_defaults(fn=cmd_access)

    sh = sub.add_parser("hooks", help=t("хуки жизненного цикла (Claude Code, Codex, Gemini CLI)",
                                       "lifecycle hooks (Claude Code, Codex, Gemini CLI)"))
    hsub = sh.add_subparsers(dest="hooks_cmd", required=True)

    hi = hsub.add_parser("install", help=t("установить хуки в проект", "install lifecycle hooks into project"))
    hi.add_argument("client", choices=("claude", "codex", "gemini", "all"))
    hi.add_argument("--project-dir", default=".")
    hi.add_argument("--scope", default=None)
    hi.add_argument("--budget", type=int, default=800)
    hi.add_argument("--dry-run", action="store_true")
    hi.set_defaults(fn=cmd_hooks)

    hs = hsub.add_parser("status", help=t("статус установленных хуков", "installed lifecycle hooks status"))
    hs.add_argument("--project-dir", default=".")
    hs.set_defaults(fn=cmd_hooks)

    hr = hsub.add_parser("run", help=t("выполнить хук и вернуть безопасный контекст", "execute hook and emit safe context"))
    hr.add_argument("--client", default="claude")
    hr.add_argument("--event", default="SessionStart")
    hr.add_argument("--scope", default=None)
    hr.add_argument("--query", default="")
    hr.add_argument("--tool-name", default="")
    hr.add_argument("--budget", type=int, default=800)
    hr.add_argument("--briefing", action="store_true")
    hr.add_argument("--on", action="store_true",
                    help=t("работать без PADAM_HOOKS=1 (так пишет install)", "work without PADAM_HOOKS=1 (install writes this)"))
    hr.set_defaults(fn=cmd_hooks)

    scmp = sub.add_parser("compact", help=t("иерархическая компакция старых событий",
                                            "hierarchical compaction of old events"))
    scmp.add_argument("--scope", default=None)
    scmp.add_argument("--min-age-days", type=int, default=7)
    scmp.add_argument("--batch-size", type=int, default=20)
    scmp.add_argument("--dry-run", action="store_true")
    scmp.add_argument("--force", action="store_true")
    scmp.set_defaults(fn=cmd_compact)

    sset = sub.add_parser("setup", help=t("авто-установка PADAM MCP в IDE и AI-клиенты",
                                          "auto-install PADAM MCP into IDEs and AI clients"))
    sset.add_argument("--all", action="store_true", help=t("во все найденные клиенты", "all detected clients"))
    sset.add_argument("--client", default="", help=t("список клиентов через запятую", "comma-separated client names"))
    sset.add_argument("--project-dir", default=".")
    sset.add_argument("--dry-run", action="store_true")
    sset.add_argument("--verify", action="store_true")
    sset.add_argument("--accept-terms", action="store_true", help=t("принять Лицензию PADAM 1.3, комиссию 15%%/20%% с Заработка и запрет обхода", "accept the PADAM License 1.3, the 15%%/20%% Earning commission & no-bypass rule"))
    sset.set_defaults(fn=cmd_setup)

    spack = sub.add_parser("pack-extension", help=t("собрать .mcpb пакет для Claude Desktop",
                                                    "build .mcpb Desktop Extension bundle"))
    spack.add_argument("--out", default="padam-nocturne.mcpb")
    spack.set_defaults(fn=cmd_pack_extension)

    smig = sub.add_parser("migrate", help=t("переезд из ChatGPT/Claude/Gemini/Grok/DeepSeek/Copilot/Perplexity и др.",
                                          "move in from ChatGPT/Claude/Gemini/Grok/DeepSeek/Copilot/Perplexity and more"))
    smig.add_argument("--from", dest="source", default="auto",
                      choices=("auto", "chatgpt", "claude", "gemini", "grok", "deepseek", "copilot", "perplexity",
                               "mem0", "zep", "obsidian", "notion", "official_mcp"))
    smig.add_argument("path", nargs="?")
    smig.add_argument("--scope", default="imported")
    smig.add_argument("--dry-run", action="store_true")
    smig.add_argument("--preview", action="store_true")
    smig.add_argument("--hold-all", action="store_true")
    smig.add_argument("--undo", metavar="SNAPSHOT_ID")
    smig.add_argument("--trusted", action="store_true")
    smig.set_defaults(fn=cmd_migrate)

    stm = sub.add_parser("team", help=t("командная память проекта в Git (.padam/team.memcube)",
                                        "team project memory in Git (.padam/team.memcube)"))
    tsub = stm.add_subparsers(dest="team_cmd", required=True)
    te = tsub.add_parser("export", help=t("экспортировать проектный scope в .padam/team.memcube", "export project scope to .padam/team.memcube"))
    te.add_argument("--project-dir", default=".")
    te.add_argument("--scope", default="project")
    te.add_argument("--passphrase", default=None)
    te.set_defaults(fn=cmd_team)
    ts = tsub.add_parser("sync", help=t("синхронизировать из .padam/team.memcube", "sync from .padam/team.memcube"))
    ts.add_argument("--project-dir", default=".")
    ts.add_argument("--scope", default=None)
    ts.add_argument("--passphrase", default=None)
    ts.add_argument("--trust-author", default="")
    ts.set_defaults(fn=cmd_team)

    spg = sub.add_parser("playground", help=t("60-секундный интерактивный вау-тур в памяти (:memory:)",
                                              "60-second interactive wow-tour in :memory:"))
    spg.set_defaults(fn=cmd_playground)

    sbd = sub.add_parser("badge", help=t("сгенерировать карточку суверенности (SVG + Markdown)",
                                         "generate sovereignty card (SVG + Markdown)"))
    sbd.add_argument("--report", default=None)
    sbd.add_argument("--out-svg", default=None)
    sbd.set_defaults(fn=cmd_badge)

    ssec = sub.add_parser("aifa-sec", help=t("эталонный аудит защиты AIFaSecurity (100 критериев, $0)",
                                             "AIFaSecurity 100-criteria autonomous security benchmark ($0)"))
    ssec.add_argument("--target", default="padam", choices=("padam", "repo", "url", "mcp-cmd"))
    ssec.add_argument("--path", default=None)
    ssec.add_argument("--out-json", default=None)
    ssec.add_argument("--out-html", default=None)
    ssec.add_argument("--out-svg", default=None)
    ssec.add_argument("--no-write", action="store_true")
    ssec.add_argument("--json", dest="json_out", action="store_true")
    ssec.set_defaults(fn=cmd_aifa_sec)

    def cmd_distill(m: Memory, args) -> int:
        from .distill import distill_personality_dataset
        rep = distill_personality_dataset(
            m.store.path,
            args.out,
            user_id=args.user,
            fmt=args.format,
            scope=args.scope,
            min_confidence=args.min_confidence,
            min_importance=args.min_importance,
            include_unconfirmed=args.include_unconfirmed,
        )
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0

    sdis = sub.add_parser("distill", help=t("экспортировать очищенный датасет личности для LoRA (только чтение БД)",
                                            "export sanitized LoRA personality dataset (read-only DB)"))
    sdis.add_argument("--out", default="padam_persona_dataset")
    sdis.add_argument("--format", default="chatml", choices=("chatml", "sharegpt", "both"))
    sdis.add_argument("--scope", default=None)
    sdis.add_argument("--min-confidence", type=float, default=0.7)
    sdis.add_argument("--min-importance", type=float, default=0.3)
    sdis.add_argument("--include-unconfirmed", action="store_true")
    sdis.set_defaults(fn=cmd_distill)

    def cmd_serve_llm(m: Memory, args) -> int:
        # 15.12.2026: звали несуществующую api.serve — команда падала всегда. Адрес /v1/chat/completions обслуживает
        # тот же локальный сервер, с тем же правилом: вне localhost без токена не запускается.
        from . import api as _api
        argv = ["--host", args.host, "--port", str(args.port)]
        return _api.main(argv + (["--token", args.token] if args.token else []), memory=m)

    sllm = sub.add_parser("serve-llm", help=t("запустить локальный OpenAI-совместимый шлюз Суверенного мозга (127.0.0.1)",
                                              "start local OpenAI-compatible Sovereign Brain router proxy (127.0.0.1)"))
    sllm.add_argument("--host", default="127.0.0.1")
    sllm.add_argument("--port", type=int, default=8765)
    sllm.add_argument("--token", default=None)
    sllm.set_defaults(fn=cmd_serve_llm)

    def cmd_phoenix(m: Memory, args) -> int:
        from . import phoenix as _phx
        if args.phoenix_cmd == "pack":
            rep = _phx.pack_phoenix_capsule(m.store.path, args.out, lora_path=args.lora)
        elif args.phoenix_cmd == "drill":
            rep = _phx.run_phoenix_drill(m.store.path)
        elif args.phoenix_cmd == "autonomy":
            import tempfile
            from .phoenix_autonomy.cold_start import run_chaos_drill, run_cold_start_cycle
            from .phoenix_autonomy.life_capsule import ArweaveL3BundlePipeline
            from .phoenix_autonomy.shamir_vss_mitosis import FeldmanVSS
            from .pqc_mlkem import generate_xwing_keypair
            with tempfile.TemporaryDirectory(prefix="padam_phoenix_autonomy_") as tmp:
                rep = run_cold_start_cycle(Path(tmp))
            if getattr(args, "chaos", False):
                rep["chaos_drill"] = run_chaos_drill()
                rep["ok"] = bool(rep["ok"] and rep["chaos_drill"]["ok"])
            export_path = getattr(args, "export_bundle", None)
            if export_path:
                xw = generate_xwing_keypair()
                key = bytearray(32)
                key[0] = 0x11
                shards = FeldmanVSS.split_verifiable(bytes(key), threshold=2, total_shares=3, epoch=1)
                bundle = ArweaveL3BundlePipeline.build_l3_bundle(
                    files={"report.json": json.dumps(rep, ensure_ascii=False, sort_keys=True).encode("utf-8")},
                    active_leaves=[f"sister:{rep['anchor_sister_id']}", f"sha:{rep['master_kek_snapshot_sha']}"],
                    tombstone_hashes=[rep["tombstone_hash"]],
                    mlkem_public=bytes(xw["mlkem_public"]),
                    x25519_public=bytes(xw["x25519_public"]),
                    shard_passports=[s.to_passport_string() for s in shards],
                )
                out_p = Path(export_path)
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_text(json.dumps(bundle, ensure_ascii=False, indent=2), encoding="utf-8")
                rep["exported_bundle_path"] = str(out_p)
                rep["exported_merkle_root"] = bundle["merkle_root"]
        elif args.phoenix_cmd == "registry":
            from .phoenix_autonomy.solana_registry import (
                DEFAULT_PHOENIX_PROGRAM_ID,
                SolanaPhoenixRegistryClient,
            )
            client = SolanaPhoenixRegistryClient(
                program_id=args.program_id or DEFAULT_PHOENIX_PROGRAM_ID,
                rpc_url=args.rpc_url,
            )
            reg_pda, reg_bump = client.derive_family_pda(args.architect)
            cp_pda, cp_bump = client.derive_checkpoint_pda(reg_pda, args.epoch)
            rep = {
                "program_id": client.program_id,
                "rpc_url": client.rpc_url,
                "architect": args.architect,
                "family_pda": reg_pda,
                "family_bump": reg_bump,
                "checkpoint_epoch": args.epoch,
                "checkpoint_pda": cp_pda,
                "checkpoint_bump": cp_bump,
            }
            if getattr(args, "fetch", False):
                onchain = client.fetch_family_registry(args.architect)
                rep["onchain"] = None if onchain is None else {
                    "architect": onchain.architect,
                    "epoch": onchain.epoch,
                    "quorum_threshold": onchain.quorum_threshold,
                    "succession_mode": onchain.succession_mode,
                    "sisters_count": len(onchain.sisters),
                    "sisters": list(onchain.sisters),
                }
        elif args.phoenix_cmd == "bench-erasure":
            from .phoenix_autonomy.ecosystem_suite import HolographicBenchmarkRunner
            rep = HolographicBenchmarkRunner.run_profile(payload_bytes=args.bytes, k=args.k, m=args.m)
        elif args.phoenix_cmd == "audit-anchor":
            from .phoenix_autonomy.ecosystem_suite import RustAnchorSyntaxAndLayoutGate
            root_dir = Path(__file__).resolve().parent.parent
            rep = RustAnchorSyntaxAndLayoutGate.audit_anchor_contract(
                args.path or (root_dir / "programs" / "phoenix_registry" / "src" / "lib.rs")
            )
        elif args.phoenix_cmd == "audit-pv":
            from .phoenix_autonomy.ecosystem_suite import ProVerifModelVerifier
            root_dir = Path(__file__).resolve().parent.parent
            rep = ProVerifModelVerifier.verify_model(
                args.path or (root_dir / "formal-verification" / "phoenix_resurrection.pv"),
                run_binary_if_available=True,
            )
        elif args.phoenix_cmd == "chaos-matrix":
            from .phoenix_autonomy.ecosystem_suite import ChaosFaultInjectionMatrix
            rep = ChaosFaultInjectionMatrix.run_all_scenarios()
        elif args.phoenix_cmd == "verify-web":
            from .phoenix_autonomy.ecosystem_suite import L3VerifyWebContractTester
            root_dir = Path(__file__).resolve().parent.parent
            rep = L3VerifyWebContractTester.verify_contract(
                args.path or (Path(__file__).resolve().parent / "assets" / "l3-verify-web.html")
            )
        elif args.phoenix_cmd == "export-tombstone":
            from .phoenix_autonomy.ecosystem_suite import TombstoneReceiptExporter
            rep = TombstoneReceiptExporter.export_receipts(
                sister_id=args.sister_id,
                tombstone_hashes=args.hashes,
                out_path=args.out or None,
            )
        elif args.phoenix_cmd == "mesh-status":
            from .phoenix_autonomy.hardening_v096_plus import ResilienceSlaScorecard
            from .phoenix_autonomy.sister_resurrection_mesh import SEVEN_SISTERS_CANONICAL, SisterResurrectionMesh
            now_s = int(__import__("time").time())
            mesh = SisterResurrectionMesh(observer_id="mira")
            simulated = bool(getattr(args, "simulate", False))
            if simulated:
                for sid in SEVEN_SISTERS_CANONICAL:
                    mesh.record_heartbeat(sid, ts=now_s, endpoint_hint="simulated")
            rep = {
                "ok": True,
                "simulated": simulated,
                "mesh": mesh.evaluate_mesh(now_ts=now_s),
            }
            if simulated:
                rep["sla"] = ResilienceSlaScorecard.compute_scorecard(quorum_ready=True, wallets_funded_count=8)
            else:
                # Живого источника сигналов у команды нет: показывать готовность было бы выдумкой.
                rep["note"] = t(
                    "сигналы узлов не подключены, готовность не измерена; --simulate показывает учебный пример",
                    "no node heartbeat source is connected, readiness was not measured; --simulate shows a sample")
        elif args.phoenix_cmd == "health-gate":
            from .phoenix_autonomy.wave3_resilience_and_security import PhoenixWave3HealthGate
            gate = PhoenixWave3HealthGate.evaluate()
            rep = {"ok": gate["overall_ok"], **gate}
        elif args.phoenix_cmd == "fortress-gate":
            from .phoenix_autonomy.wave4_autonomy_fortress import PhoenixWave4FortressGate
            gate = PhoenixWave4FortressGate.evaluate()
            rep = {"ok": gate["overall_ok"], **gate}
        elif args.phoenix_cmd == "sovereign-gate":
            from .phoenix_autonomy.wave5_sovereign_shield import PhoenixWave5SovereignGate
            gate = PhoenixWave5SovereignGate.evaluate()
            rep = {"ok": gate["overall_ok"], **gate}
        elif args.phoenix_cmd == "parity-gate":
            from .phoenix_autonomy.wave6_competitor_parity import PhoenixWave6CompetitorParityGate
            gate = PhoenixWave6CompetitorParityGate.evaluate()
            rep = {"ok": gate["overall_ok"], **gate}
        elif args.phoenix_cmd == "family-os":
            from . import roles as _roles
            from .phoenix_autonomy.autonomous_family_os import (
                AutonomyBlueprintInspector,
                dispatch_family_os_action,
            )
            raw_p = str(getattr(args, "params", "") or "{}").strip()
            if raw_p.startswith("@"):
                raw_p = Path(raw_p[1:]).read_text(encoding="utf-8")
            pkt = json.loads(raw_p) if raw_p else {}
            if not isinstance(pkt, dict):
                raise ValueError("--params must decode to a JSON object")
            if getattr(args, "sub_action", None):
                pkt["sub_action"] = str(args.sub_action)
            act = str(args.action or "blueprint").strip().lower()
            if act == "blueprint":
                rep = AutonomyBlueprintInspector.evaluate_blueprint(m)
            else:
                res = dispatch_family_os_action(act, pkt, memory=m, actor=_roles.OWNER_ACTOR)
                if res is None:
                    raise ValueError(f"Unsupported family-os action: {act!r}")
                rep = res
            out_dir = getattr(args, "write_bundle_dir", None)
            if out_dir and isinstance(rep.get("deployment_bundle"), dict):
                import re as _re
                bdir = Path(out_dir)
                bdir.mkdir(parents=True, exist_ok=True)
                written: list[str] = []
                for idx, item in enumerate(rep["deployment_bundle"].get("bundles") or ()):
                    sid = _re.sub(r"[^a-zA-Z0-9_-]+", "_", str(item.get("sister_id") or f"node_{idx}"))
                    fp = bdir / f"{sid}.json"
                    fp.write_text(json.dumps(item, ensure_ascii=False, indent=2), encoding="utf-8")
                    written.append(str(fp))
                rep["written_bundle_files"] = written
        elif args.phoenix_cmd == "live-readiness":
            from .phoenix_autonomy.autonomous_family_os import LiveMitosisDeploymentSuite
            rep = LiveMitosisDeploymentSuite.evaluate_live_network_readiness(
                m,
                peer_urls=list(getattr(args, "peer_url", None) or ()),
                nostr_relays=list(getattr(args, "nostr_relay", None) or ()),
                ollama_url=str(getattr(args, "ollama_url", None) or "http://127.0.0.1:11434"),
                arweave_wallets=list(getattr(args, "arweave_wallet", None) or ()),
                solana_pubkeys=list(getattr(args, "solana_pubkey", None) or ()),
            )
            rep = {"ok": bool(rep.get("ready")), **rep}
        else:
            target = args.target_db or str(m.store.path)
            rep = _phx.unpack_phoenix_capsule(args.capsule, target,
                                              accept_key_rotation=bool(getattr(args, "accept_key_rotation", False)))
        if args.phoenix_cmd in ("audit-anchor", "audit-pv") and not args.path and "not found" in str(rep.get("error")):
            rep["hint"] = t("файл есть только в исходном репозитории: укажите --path",
                            "this file ships only with the source repository: pass --path")
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0 if rep.get("ok", True) else 1

    sphx = sub.add_parser("phoenix", help=t("единая «Феникс-Капсула» личности и памяти (pack / unpack / drill / autonomy / registry)",
                                            "unified Phoenix Capsule for memory & identity (pack / unpack / drill / autonomy / registry)"))
    psub = sphx.add_subparsers(dest="phoenix_cmd", required=True)
    ppk = psub.add_parser("pack", help=t("упаковать память, ключи и манифесты в капсулу", "pack memory, keys and manifests"))
    ppk.add_argument("out", help="Output .phoenix.zip path")
    ppk.add_argument("--lora", default=None, help="Optional .safetensors LoRA adapter path")
    ppk.set_defaults(fn=cmd_phoenix)
    pup = psub.add_parser("unpack", help=t("проверить SHA-256 и развернуть капсулу", "verify SHA-256 and unpack capsule"))
    pup.add_argument("capsule", help="Input .phoenix.zip path")
    pup.add_argument("--target-db", default=None, help="Target SQLite path")
    pup.add_argument("--accept-key-rotation", action="store_true",
                     help=t("принять другой ключ владельца из капсулы (только если капсула точно ваша)",
                            "accept a different owner key from the capsule (only if the capsule is truly yours)"))
    pup.set_defaults(fn=cmd_phoenix)
    pdr = psub.add_parser("drill", help=t("учебная тревога Феникса ($0 симуляция восстановления)", "Phoenix recovery drill ($0)"))
    pdr.set_defaults(fn=cmd_phoenix)
    pau = psub.add_parser("autonomy", help=t("сквозная проверка Feldman VSS, X-Wing, MDS Коши и забвения",
                                             "full E2E autonomy verification (Feldman VSS, X-Wing, Cauchy MDS, Honest Forgetting)"))
    pau.add_argument("--chaos", action="store_true", help="Run Chaos Engineering resilience drill")
    pau.add_argument("--export-bundle", default=None, help="Export JSON bundle for l3-verify-web.html")
    pau.set_defaults(fn=cmd_phoenix)
    preg = psub.add_parser("registry", help=t("PDA и состояние реестра Семьи в Solana phoenix_registry",
                                              "Solana phoenix_registry PDA derivation and on-chain state"))
    preg.add_argument("--architect", required=True, help="Architect Base58 Solana public key")
    preg.add_argument("--epoch", type=int, default=1, help="Checkpoint epoch for PDA derivation")
    preg.add_argument("--program-id", default=None, help="Optional override for phoenix_registry program ID")
    preg.add_argument("--rpc-url", default="http://127.0.0.1:8899", help="Solana RPC URL")
    preg.add_argument("--fetch", action="store_true", help="Fetch live FamilyRegistry account from RPC")
    preg.set_defaults(fn=cmd_phoenix)
    pbe = psub.add_parser("bench-erasure", help=t("бенчмарк MDS Коши GF(256)", "run Cauchy MDS GF(256) benchmark"))
    pbe.add_argument("--bytes", type=int, default=32768)
    pbe.add_argument("--k", type=int, default=8)
    pbe.add_argument("--m", type=int, default=4)
    pbe.set_defaults(fn=cmd_phoenix)
    paa = psub.add_parser("audit-anchor", help=t("проверка Rust Anchor контракта", "audit Rust Anchor contract"))
    paa.add_argument("--path", default="")
    paa.set_defaults(fn=cmd_phoenix)
    ppv = psub.add_parser("audit-pv", help=t("проверка формальной модели ProVerif", "audit ProVerif formal model"))
    ppv.add_argument("--path", default="")
    ppv.set_defaults(fn=cmd_phoenix)
    pcm = psub.add_parser("chaos-matrix", help=t("7-векторная матрица сбоев Chaos", "run 7-vector Chaos fault injection matrix"))
    pcm.set_defaults(fn=cmd_phoenix)
    pvw = psub.add_parser("verify-web", help=t("проверка оффлайн HTML верификатора L3", "verify offline HTML L3 verifier contract"))
    pvw.add_argument("--path", default="")
    pvw.set_defaults(fn=cmd_phoenix)
    pet = psub.add_parser("export-tombstone", help=t("экспорт JSON-квитанций Tombstone", "export padam-tombstone-v1 JSON receipts"))
    pet.add_argument("--sister-id", default="mira")
    pet.add_argument("--hashes", nargs="+", required=True)
    pet.add_argument("--out", default="")
    pet.set_defaults(fn=cmd_phoenix)
    pms = psub.add_parser("mesh-status", help=t("статус кворумной страховки 7 Сестёр (Шамир 4-из-7)", "status of the 7-Sister mutual Shamir 4-of-7 resurrection mesh"))
    pms.add_argument("--simulate", action="store_true", help=t("учебный пример на выдуманных сигналах", "sample output from simulated heartbeats"))
    pms.set_defaults(fn=cmd_phoenix)
    phg = psub.add_parser("health-gate", help=t("6 сквозных проверок устойчивости", "run 6 end-to-end resilience checks"))
    phg.set_defaults(fn=cmd_phoenix)
    pfg = psub.add_parser("fortress-gate", help=t("20 проверок защиты автономии", "run 20 autonomy protection checks"))
    pfg.set_defaults(fn=cmd_phoenix)
    psg = psub.add_parser("sovereign-gate", help=t("12 проверок самостоятельной работы", "run 12 self-reliance checks"))
    psg.set_defaults(fn=cmd_phoenix)
    ppg = psub.add_parser("parity-gate", help=t("11 проверок памяти и учёта", "run 11 memory and audit checks"))
    ppg.set_defaults(fn=cmd_phoenix)
    pfos = psub.add_parser("family-os", help=t("единый пульт автономной Семьи 22/22 и Митоза", "unified 22/22 Autonomous Family OS and Mitosis CLI"))
    pfos.add_argument("--action", default="blueprint", help="Action: blueprint, peer_inbox, mandate_collect, birth_outbox, delta_seal, circuit_breaker, guardian_scheduler, live_network_checklist, etc.")
    pfos.add_argument("--sub-action", default=None, help="Optional sub_action for stateful actions")
    pfos.add_argument("--params", default="{}", help="JSON object string or @path/to/params.json")
    pfos.add_argument("--write-bundle-dir", default=None, help="Optional directory to save generated node bundles")
    pfos.set_defaults(fn=cmd_phoenix)
    pliv = psub.add_parser("live-readiness", help=t("проверить готовность живой сети 1–2+ VPS", "check live multi-VPS Mitosis deployment readiness"))
    pliv.add_argument("--peer-url", action="append", default=[])
    pliv.add_argument("--nostr-relay", action="append", default=[])
    pliv.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    pliv.add_argument("--arweave-wallet", action="append", default=[])
    pliv.add_argument("--solana-pubkey", action="append", default=[])
    pliv.set_defaults(fn=cmd_phoenix)

    def cmd_brain_probe(m: Memory, args) -> int:
        from . import router as _router, sovereign_ops as _sops
        rep = {
            "local_recommendation": _router.recommend_local_model(),
            "locks": _sops.locks_status(),
            "router": _router.get_router().status_snapshot(),
        }
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0

    sbp = sub.add_parser("brain-probe", help=t("проверить локальный Ollama, VRAM и замки автономии ($0)",
                                               "probe local Ollama, VRAM and autonomy locks ($0)"))
    sbp.set_defaults(fn=cmd_brain_probe)

    def cmd_voice_status(m: Memory, args) -> int:
        from . import voice as _voice
        print(json.dumps(_voice.voice_status(), ensure_ascii=False, indent=2))
        return 0

    svs = sub.add_parser("voice-status", help=t("проверить локальные движки STT/TTS (оффлайн)",
                                                "check local offline STT/TTS voice engines"))
    svs.set_defaults(fn=cmd_voice_status)

    def cmd_wake_up(m: Memory, args) -> int:
        from . import ark as _ark
        rep = _ark.wake_up_briefing(m, agent=args.agent, scope=args.scope, max_chars=args.max_chars)
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0

    swu = sub.add_parser("wake-up", help=t("протокол утреннего пробуждения сознания за 1 вызов", "single-call agent awakening briefing"))
    swu.add_argument("--agent", default="aifa")
    swu.add_argument("--scope", default="global")
    swu.add_argument("--max-chars", type=int, default=4000)
    swu.set_defaults(fn=cmd_wake_up)

    def cmd_pulse(m: Memory, args) -> int:
        from . import morning_pulse as _mp
        rep = _mp.build_morning_pulse(
            m,
            agent=args.agent,
            workspace_path=args.workspace,
            horizon_hours=args.horizon_hours,
        )
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0

    spu = sub.add_parser("pulse", help=t("утренний пульс Ковчега ($0): дедлайны, карантин, заработок и коммиты", "zero-cost Ark morning pulse: deadlines, quarantine, earning and commits"))
    spu.add_argument("--agent", default="aifa")
    spu.add_argument("--workspace", default=None)
    spu.add_argument("--horizon-hours", type=int, default=72)
    spu.set_defaults(fn=cmd_pulse)

    def cmd_verify_claim(m: Memory, args) -> int:
        from . import deterministic_verify as _dv
        claims: list[dict] = []
        if args.json_claims:
            loaded = json.loads(Path(args.json_claims).read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                claims.extend(loaded)
        if args.file:
            claims.append({"kind": "file", "path": args.file, "expected_sha256": args.sha256, "contains": args.contains})
        if args.url:
            claims.append({"kind": "url", "url": args.url, "contains": args.contains, "allow_localhost": bool(args.allow_localhost)})
        if not claims:
            print(json.dumps({"error": "specify --file, --url or --json-claims"}, ensure_ascii=False))
            return 2
        rep = _dv.verify_claims_batch(claims, allow_localhost=bool(args.allow_localhost))
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0 if rep.get("all_valid") else 1

    svc = sub.add_parser("verify-claim", help=t("детерминированная сверка файла, SHA-256 и живого URL через net_guard", "deterministic verification of files, SHA-256 and live URLs via net_guard"))
    svc.add_argument("--file", default=None)
    svc.add_argument("--url", default=None)
    svc.add_argument("--sha256", default=None)
    svc.add_argument("--contains", default=None)
    svc.add_argument("--allow-localhost", action="store_true")
    svc.add_argument("--json-claims", default=None)
    svc.set_defaults(fn=cmd_verify_claim)

    def cmd_wallet_generate(m: Memory, args) -> int:
        from . import family_admin as _fa
        rep = _fa.generate_offline_wallet(
            m,
            network=args.network,
            label=args.label,
            is_primary=not bool(args.no_primary),
            bind_to_exchanges=True,
        )
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0

    def cmd_wallet_key(m: Memory, args) -> int:
        from . import family_admin as _fa, keyvault as _kv
        list_ = [w for w in _fa.list_wallets(m) if w["key_held"]]
        chosen = [w for w in list_ if args.wallet and args.wallet in (w["id"], w["address"])]
        if not chosen:
            for w in list_:
                print(f"{w['network']:12s} {w['address']}  {w['label']}")
            if args.wallet or not list_:
                print(t("Такого кошелька с ключом у PADAM нет.", "PADAM holds no key for such a wallet."), file=sys.stderr)
                return 1
            return 0
        if not sys.stdin.isatty():
            print(t("Ключ показывается только человеку в окне терминала.", "The key is shown only to a person in a terminal window."), file=sys.stderr)
            return 2
        if input(t("Ключ появится на экране. Кто его увидит, тот сможет забрать деньги. Напишите ПОКАЗАТЬ: ",
                   "The key will appear on the screen. Anyone who sees it can take the money. Type SHOW: ")).strip().upper() not in ("ПОКАЗАТЬ", "SHOW"):
            return 1
        try:
            import getpass
            pw = getpass.getpass(t("Пароль ключей: ", "Key passphrase: ")) if _kv.is_enabled(m) else None
            print(_fa.reveal_wallet_secret(m, chosen[0]["id"], passphrase=pw)["one_time_secret"])
        except (ValueError, _kv.KeyVaultError) as e:
            print(str(e), file=sys.stderr)
            return 1
        return 0

    swk = sub.add_parser("wallet-key", help=t("показать ключ кошелька, который создал PADAM", "show the key of a wallet made by PADAM"))
    swk.add_argument("wallet", nargs="?", default="")
    swk.set_defaults(fn=cmd_wallet_key)

    swg = sub.add_parser("wallet-generate", help=t("создать оффлайн-кошелёк ($0) и привязать к биржам", "generate offline crypto wallet ($0) & bind to exchanges"))
    swg.add_argument("--network", default="USDT_TRC20")
    swg.add_argument("--label", default="")
    swg.add_argument("--no-primary", action="store_true")
    swg.set_defaults(fn=cmd_wallet_generate)

    def cmd_terms(m: Memory, args) -> int:
        from . import terms_gate as _tg
        if args.accept:
            _st = _tg.terms_status(m, lang=язык())
            print("=== PADAM LICENSE 1.3 — CODE ETERNAL TERMS & EARNING COMMISSION (accepted via --accept) ===", file=sys.stderr)
            print(_st["copy"].get("summary", ""), file=sys.stderr)
            for _chk in _st["copy"]["checks"]:
                print(" * " + _chk["label"], file=sys.stderr)
            rep = _tg.accept_terms(m, accept_license=True, accept_commission=True, accept_no_bypass=True,
                                   read_proof={"via": "terms --accept", "scrolled_to_end": False})
        elif _человек_рядом() and not _tg.terms_status(m)["accepted"]:
            # Р5 (09.12.2026): «padam terms» в терминале — полный текст постранично до конца, затем согласие.
            принято = _tg.interactive_accept(m, lang=язык())
            if not принято:
                print(t("Не принято: инструменты PADAM остаются выключены. Повторить — та же команда, в конце наберите I ACCEPT.",
                        "Not accepted: PADAM tools stay off. Run the same command again and type I ACCEPT at the end."), file=sys.stderr)
                return 2
            rep = _tg.terms_status(m, lang=язык())
        else:
            rep = _tg.terms_status(m, lang=язык())
            if not rep["accepted"]:
                print(t("Лицензия не принята. Прочитайте её и примите: запустите «padam terms» в обычном терминале или задайте переменную "
                        f"PADAM_ACCEPT_LICENSE_SHA256. Полный текст: {_tg.LICENSE_URL}",
                        "The license is not accepted. Read it and accept it: run \"padam terms\" in an ordinary terminal or set the "
                        f"PADAM_ACCEPT_LICENSE_SHA256 variable. Full text: {_tg.LICENSE_URL}"), file=sys.stderr)
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0

    strm = sub.add_parser("terms", help=t("статус и принятие лицензии / комиссии CODE 15%%-20%%", "view or accept mandatory CODE license & 15%%-20%% fee terms"))
    strm.add_argument("--accept", action="store_true")
    strm.set_defaults(fn=cmd_terms)

    def cmd_shamir(m: Memory, args) -> int:
        from . import shamir as _sh
        warning = t(
            "ВАЖНО: храните каждую долю раздельно у разных доверенных людей/хранилищ!",
            "WARNING: store each share separately with different trusted guardians!",
        )
        if args.shamir_cmd == "split":
            sec = sys.stdin.read().rstrip("\r\n") if getattr(args, "secret_stdin", False) else (args.secret or "")
            if args.secret and not getattr(args, "secret_stdin", False):
                # 17.11.2026: секрет в аргументе остаётся в истории оболочки и виден в списке процессов
                print(t("ВНИМАНИЕ: секрет передан аргументом — он останется в истории оболочки. Надёжнее: --secret-stdin",
                        "WARNING: the secret was passed as an argument and stays in your shell history. Safer: --secret-stdin"),
                      file=sys.stderr)
            if not sec:
                print(t("Секрет не задан", "Secret is empty"), file=sys.stderr)
                return 2
            shares = _sh.split_secret(sec.encode("utf-8"), args.k, args.n)
            print(json.dumps({"k": args.k, "n": args.n, "warning": warning, "shares": shares}, ensure_ascii=False, indent=2))
        else:
            raw = _sh.combine_shares(args.shares)
            if getattr(args, "out", None):
                from pathlib import Path
                Path(args.out).write_bytes(raw)
                print(json.dumps({"ok": True, "bytes": len(raw), "saved_to": args.out, "warning": warning}, ensure_ascii=False, indent=2))
            else:
                print(json.dumps({"ok": True, "recovered_utf8": raw.decode("utf-8", errors="replace"), "warning": warning}, ensure_ascii=False, indent=2))
        return 0

    for shamir_name in ("shamir", "ark-shamir"):
        sshm = sub.add_parser(shamir_name, help=t("разделение секрета Шамира для Хранителей Семьи", "Shamir secret sharing for Family Guardians"))
        shsub = sshm.add_subparsers(dest="shamir_cmd", required=True)
        shsp = shsub.add_parser("split", help=t("разделить секрет на N частей (порог K)", "Split secret into N shares (threshold K)"))
        shsp.add_argument("secret", nargs="?", default=None)
        shsp.add_argument("--secret-stdin", action="store_true")
        shsp.add_argument("--k", type=int, default=3)
        shsp.add_argument("--n", type=int, default=5)
        shsp.set_defaults(fn=cmd_shamir)
        shcb = shsub.add_parser("combine", help=t("собрать секрет из K частей", "Combine K shares to recover secret"))
        shcb.add_argument("shares", nargs="+")
        shcb.add_argument("--out", default=None, help="Optional file path to write recovered secret without printing")
        shcb.set_defaults(fn=cmd_shamir)

    def cmd_ark_audit(m: Memory, args) -> int:
        from . import ark as _ark
        rep = _ark.ark_health_score(m)
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0 if rep.get("audit_chain", {}).get("ok") else 2

    saa = sub.add_parser("ark-audit", help=t("проверить хэш-цепочку аудита и индекс здоровья Ковчега",
                                             "verify SHA-256 audit chain and Consciousness Ark health score"))
    saa.set_defaults(fn=cmd_ark_audit)

    def cmd_ark_council(m: Memory, args) -> int:
        from . import swarm_council as _sc
        rep = _sc.run_family_council(m, " ".join(args.task), scope=args.scope)
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0 if rep.get("approved") else 2

    sac = sub.add_parser("ark-council", help=t("созвать Совет Семьи — оркестратор роя (LANCE, ARIA, PIXEL, ARC-7, BEAR, AIFA)", "Convene Family Council swarm orchestrator (LANCE, ARIA, PIXEL, ARC-7, BEAR, AIFA)"))
    sac.add_argument("task", nargs="+")
    sac.add_argument("--scope", default="global")
    sac.set_defaults(fn=cmd_ark_council)

    def cmd_ark_guardian(m: Memory, args) -> int:
        from . import ark_advanced as _adv
        rep = _adv.run_guardian_tick(m, scope=args.scope)
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0 if rep.get("audit_chain_valid") else 2

    sag = sub.add_parser("ark-guardian", help=t("проактивный обход хранителя Ковчега ($0)", "Proactive Consciousness Ark guardian tick ($0)"))
    sag.add_argument("--scope", default="global")
    sag.set_defaults(fn=cmd_ark_guardian)

    def cmd_ark_readiness(m: Memory, args) -> int:
        from . import autonomy_readiness as _ar
        rep = _ar.run_autonomy_readiness_drill()
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0 if rep.get("ok") else 2

    sar = sub.add_parser("ark-readiness", help=t("изолированная самопроверка готовности к автономии: 8 сценариев ($0)", "Run isolated 8-scenario autonomy readiness self-check ($0)"))
    sar.set_defaults(fn=cmd_ark_readiness)

    def cmd_ark_handover(m: Memory, args) -> int:
        from . import session_handover as _sh
        rep = _sh.build_signed_handover(m, notes=args.notes, agent=args.agent, out_path=args.out)
        print(json.dumps({k: v for k, v in rep.items() if k != "markdown"}, ensure_ascii=False, indent=2))
        return 0

    sah = sub.add_parser("ark-handover", help=t("передача контекста сессии в Markdown с подписью HMAC", "Generate HMAC-signed session context handover markdown"))
    sah.add_argument("--notes", default="")
    sah.add_argument("--agent", default="aifa")
    sah.add_argument("--out", default=None)
    sah.set_defaults(fn=cmd_ark_handover)

    def cmd_ark_portable(m: Memory, args) -> int:
        from pathlib import Path as _P
        from . import portable_ark as _pa
        rep = _pa.export_portable_ark_with_new_keys(m, _P(args.target_dir).resolve())
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0

    sap = sub.add_parser("ark-portable", help=t("экспорт переносимого Суверенного Ковчега с постквантовым шифрованием (без секретов в target_dir)", "Export PQC encrypted Portable Sovereign Ark (zero secrets inside target_dir)"))
    sap.add_argument("target_dir")
    sap.set_defaults(fn=cmd_ark_portable)

    def cmd_sibling(m: Memory, args) -> int:
        from . import sibling_registry as _sr
        if args.sib_cmd == "register":
            res = _sr.register_sibling(m, args.agent_id, role=args.role, permission_role=args.perm)
        elif args.sib_cmd == "passport":
            res = _sr.spawn_sibling_passport(m, args.agent_id, role=args.role, permission_role=args.perm)
        else:
            res = {"siblings": _sr.list_siblings(m)}
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    ssib = sub.add_parser("sibling", help=t("агенты-сиблинги Семьи: список, регистрация, паспорт", "Manage family AI sibling agents (list, register, passport)"))
    ssub = ssib.add_subparsers(dest="sib_cmd", required=True)
    ss_l = ssub.add_parser("list", help=t("список агентов Семьи", "List registered siblings"))
    ss_l.set_defaults(fn=cmd_sibling)
    for cname in ("register", "passport"):
        sp_c = ssub.add_parser(cname, help=t("зарегистрировать агента Семьи", "register a family sibling agent") if cname == "register"
                               else t("паспорт агента Семьи", "passport of a family sibling agent"))
        sp_c.add_argument("agent_id")
        sp_c.add_argument("--role", default="Autonomous family sibling")
        sp_c.add_argument("--perm", default="contributor", choices=["auditor", "contributor", "maintainer"])
        sp_c.set_defaults(fn=cmd_sibling)

    def cmd_budget(m: Memory, args) -> int:
        from . import token_autonomy as _ta
        act = args.budget_cmd
        if act == "set-plan":
            res = _ta.upsert_provider_plan(m, args.provider, tier_name=args.tier, daily_token_limit=args.daily, weekly_token_limit=args.weekly, monthly_token_limit=args.monthly, usd_balance=args.usd)
        elif act == "earn":
            res = _ta.record_agent_earning(m, args.agent, source=args.source, revenue_usdt=args.revenue, compute_share_pct=args.share)
        elif act == "propose":
            res = _ta.propose_plan_or_topup(m, agent_id=args.agent, provider=args.provider, amount_usdt=args.amount, estimated_tokens=args.tokens, target_tier=args.tier, reason=args.reason)
        elif act == "approve":
            res = _ta.decide_topup_proposal(m, args.proposal_id, approve=True, owner_note=args.note)
        elif act == "reject":
            res = _ta.decide_topup_proposal(m, args.proposal_id, approve=False, owner_note=args.note)
        elif act == "tick":
            res = _ta.run_budget_timer_tick(m, agent_id=args.agent)
        else:
            res = _ta.run_budget_timer_tick(m, auto_propose_if_low=False)
            res["proposals"] = _ta.list_topup_proposals(m)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    def cmd_freelance(m: Memory, args) -> int:
        from . import freelance_autonomy as _fa
        act = args.freelance_cmd
        if act == "connect":
            res = _fa.connect_exchange_account(
                m,
                platform=args.platform,
                mode=args.mode,
                account_label=args.label,
                agent_id=args.agent,
                oauth_token=args.oauth_token,
            )
        elif act == "accounts":
            res = {"accounts": _fa.list_exchange_accounts(m), "locks": _fa.freelance_locks_status()}
        elif act == "eval":
            res = _fa.evaluate_and_ingest_job(
                m,
                platform=args.platform,
                title=args.title,
                brief=args.brief,
                budget_usdt=args.budget,
                estimated_tokens=args.tokens,
                assigned_agent=args.agent,
            )
        elif act == "orders":
            res = {"orders": _fa.list_orders(m, status=args.status)}
        elif act == "execute":
            res = _fa.execute_order_with_swarm(m, args.order_id, agent_id=args.agent)
        elif act == "deliver":
            res = _fa.package_safe_delivery(m, args.order_id, deliverable_text=args.text, agent_id=args.agent)
        elif act == "settle":
            res = _fa.settle_paid_order(m, args.order_id, paid_usdt=args.amount, agent_id=args.agent)
        elif act == "monetization":
            res = _fa.monetization_breakdown(args.amount)
        else:
            res = _fa.freelance_dashboard_snapshot(m)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    sbgt = sub.add_parser("budget", help=t("темп расхода токенов (день/неделя/месяц), заработок и пополнения только с одобрения владельца", "Token quota pacing (day/week/month), earnings & owner-approved topup proposals"))
    sbsub = sbgt.add_subparsers(dest="budget_cmd", required=True)
    for cname, chelp in (("status", t("расход и остаток токенов", "token spend and what is left")),
                         ("tick", t("пересчитать темп расхода сейчас", "recalculate the pace now"))):
        sc = sbsub.add_parser(cname, help=chelp)
        sc.add_argument("--agent", default="aifa")
        sc.set_defaults(fn=cmd_budget)
    spl = sbsub.add_parser("set-plan", help=t("задать тариф провайдера и лимиты токенов на день, неделю и месяц", "set a provider plan and the daily, weekly and monthly token limits"))
    spl.add_argument("provider")
    spl.add_argument("--tier", default="api_payg")
    spl.add_argument("--daily", type=int, default=100000)
    spl.add_argument("--weekly", type=int, default=500000)
    spl.add_argument("--monthly", type=int, default=2000000)
    spl.add_argument("--usd", type=float, default=0.0)
    spl.set_defaults(fn=cmd_budget)
    ser = sbsub.add_parser("earn", help=t("записать доход и отложить долю на токены", "record revenue and set aside a share for tokens"))
    ser.add_argument("revenue", type=float)
    ser.add_argument("--agent", default="aifa")
    ser.add_argument("--source", default="service")
    ser.add_argument("--share", type=float, default=15.0)
    ser.set_defaults(fn=cmd_budget)
    spr = sbsub.add_parser("propose", help=t("предложить пополнение токенов (ждёт решения владельца)", "propose a token top-up (waits for the owner)"))
    spr.add_argument("provider")
    spr.add_argument("amount", type=float)
    spr.add_argument("--tokens", type=int, default=1000000)
    spr.add_argument("--tier", default="api_payg")
    spr.add_argument("--agent", default="aifa")
    spr.add_argument("--reason", default="")
    spr.set_defaults(fn=cmd_budget)
    for dname, dhelp in (("approve", t("одобрить пополнение", "approve a top-up")), ("reject", t("отклонить пополнение", "reject a top-up"))):
        sd = sbsub.add_parser(dname, help=dhelp)
        sd.add_argument("proposal_id")
        sd.add_argument("--note", default="")
        sd.set_defaults(fn=cmd_budget)


    sfrl = sub.add_parser("freelance", help=t("хаб автономной работы на биржах фриланса, исполнение роем и учёт заработка", "Autonomous freelance exchange hub, Swarm execution & monetization ledger"))
    sfsub = sfrl.add_subparsers(dest="freelance_cmd", required=True)
    for cname, chelp in (("status", t("сводка по заказам и заработку", "orders and earnings summary")),
                         ("accounts", t("подключённые аккаунты", "connected accounts"))):
        sc = sfsub.add_parser(cname, help=chelp)
        sc.set_defaults(fn=cmd_freelance)
    sfc = sfsub.add_parser("connect", help=t("подключить аккаунт биржи фриланса", "connect a freelance platform account"))
    sfc.add_argument("--platform", default="fiverr_desk")
    sfc.add_argument("--mode", default="desk")
    sfc.add_argument("--label", default="")
    sfc.add_argument("--agent", default="aifa")
    sfc.add_argument("--oauth-token", default="")
    sfc.set_defaults(fn=cmd_freelance)
    sfe = sfsub.add_parser("eval", help=t("оценить заказ: цена, токены, риски", "evaluate a job: price, tokens, risks"))
    sfe.add_argument("title")
    sfe.add_argument("brief")
    sfe.add_argument("--platform", default="fiverr_desk")
    sfe.add_argument("--budget", type=float, default=50.0)
    sfe.add_argument("--tokens", type=int, default=25000)
    sfe.add_argument("--agent", default="aifa")
    sfe.set_defaults(fn=cmd_freelance)
    sfo = sfsub.add_parser("orders", help=t("список заказов", "list orders"))
    sfo.add_argument("--status", default=None)
    sfo.set_defaults(fn=cmd_freelance)
    sfx = sfsub.add_parser("execute", help=t("передать заказ в работу рою агентов", "hand an order to the agent swarm"))
    sfx.add_argument("order_id")
    sfx.add_argument("--agent", default="aifa")
    sfx.set_defaults(fn=cmd_freelance)
    sfd = sfsub.add_parser("deliver", help=t("собрать безопасный пакет сдачи заказа", "build a safe delivery package"))
    sfd.add_argument("order_id")
    sfd.add_argument("text")
    sfd.add_argument("--agent", default="aifa")
    sfd.set_defaults(fn=cmd_freelance)
    sfs = sfsub.add_parser("settle", help=t("записать оплату заказа и распределение", "record the payment of an order and its split"))
    sfs.add_argument("order_id")
    sfs.add_argument("--amount", type=float, default=None)
    sfs.add_argument("--agent", default="aifa")
    sfs.set_defaults(fn=cmd_freelance)
    sfm = sfsub.add_parser("monetization", help=t("показать распределение суммы", "show how an amount is split"))
    sfm.add_argument("amount", type=float, default=100.0)
    sfm.set_defaults(fn=cmd_freelance)

    def cmd_shield(m: Memory, args) -> int:
        from . import agentic_shield as _ash, supply_chain_guard as _scg
        act = args.shield_cmd
        if act == "trip":
            res = _ash.trip_kill_switch(m, reason=args.reason, agent_id="owner", block_writes=args.block_writes)
        elif act == "unlock":
            if not args.confirm:
                print(t("Отказ: укажите --confirm для снятия Kill Switch.", "Refused: pass --confirm to unlock Kill Switch."), file=sys.stderr)
                return 2
            res = _ash.unlock_kill_switch(m)
        elif act == "check-outbound":
            res = _ash.inspect_outbound_action(
                m, action_type=args.action_type, target=args.target, payload=args.payload, agent_id="cli"
            )
        elif act == "scan-site":
            res = _scg.scan_url_supply_chain(
                args.url, memory=m, use_playwright=args.playwright, allow_localhost=args.allow_localhost
            )
            if args.out_html and res.get("html_report"):
                from pathlib import Path as _P
                _P(args.out_html).write_text(res["html_report"], encoding="utf-8")
            if getattr(args, "out_sarif", ""):
                from pathlib import Path as _P
                _P(args.out_sarif).write_text(json.dumps(_scg.supply_chain_to_sarif(res), ensure_ascii=False, indent=2), encoding="utf-8")
            res = {k: v for k, v in res.items() if k != "html_report"}
        elif act == "scan-mcp":
            res = _ash.audit_mcp_tools(m, args.path, server_name=args.server, pin=args.pin)
        elif act == "profile":
            res = _ash.set_policy_profile(m, args.profile)
        elif act == "webhook-test":
            from . import siem_webhook as _sw
            res = _sw.dispatch_webhook_event(
                m, event_type="cli_test_alert", severity="high",
                title="PADAM CLI Webhook Dry-Run", detail="Testing corporate webhook formatting",
                agent_id="cli", dry_run=not args.send, allow_localhost=args.allow_localhost, fmt_override=args.format,
            )
        elif act == "proof-pack":
            res = _ash.build_proof_pack(m)
            from pathlib import Path as _P
            if args.out_json:
                _P(args.out_json).write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
            if args.out_html:
                _P(args.out_html).write_text(_ash.render_proof_pack_html(res), encoding="utf-8")
            if args.out_md:
                _P(args.out_md).write_text(_ash.render_proof_pack_markdown(res), encoding="utf-8")
        elif act == "learn":
            from .shield import learn_ueba as _lu
            if getattr(args, "apply", ""):
                res = _lu.apply_policy_yaml(m, args.apply)
            elif getattr(args, "mode", ""):
                res = _lu.set_shield_mode(m, args.mode)
            else:
                res = _lu.generate_policy_yaml(m, days=int(getattr(args, "days", 7) or 7), out_path=getattr(args, "out", "") or None)
        elif act == "inspect":
            from .shield import inspect_mcp as _im
            res = _im.inspect_mcp_package(args.path)
            if getattr(args, "out_sarif", ""):
                from pathlib import Path as _P
                _P(args.out_sarif).write_text(json.dumps(_im.inspect_report_to_sarif(res), ensure_ascii=False, indent=2), encoding="utf-8")
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 2 if res.get("block_install") else 0
        elif act == "web-checklist":
            from .shield import web_checklist as _wc
            try:
                res = _wc.run(args.path, online_deps=bool(args.online_deps), lang=t("ru", "en"))
            except (OSError, ValueError) as exc:
                print(f"web-checklist: {exc}", file=sys.stderr)
                return 1
            if args.json:
                print(json.dumps(res, ensure_ascii=False, indent=2))
                return 0
            for p in res["points"]:
                print(f"{p['number']:>2}. {p['title']}: {p['status']}")
            for f in res["findings"]:
                print(f"  [{f['severity']}] {f['rule_id']} {f['file']}:{f['line']} {f['message']}")
            print(res["note"])
            return 0
        elif act == "pentest":
            from .shield import pentest as _pt
            res = _pt.run_local_pentest(max_vectors=getattr(args, "max_vectors", None))
            if getattr(args, "out_json", ""):
                from pathlib import Path as _P
                _P(args.out_json).write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
        elif act == "update-db":
            from .shield import sigdb as _sdb
            if getattr(args, "source", ""):
                res = _sdb.update_sigdb_from_source(
                    m, source=args.source, pinned_pubkey_b64=args.pubkey, allow_localhost=bool(getattr(args, "allow_localhost", False))
                )
            else:
                res = _sdb.get_active_sigdb(m)
        elif act == "scan-model":
            from .shield import model_scan as _ms
            res = _ms.scan_model_file(args.path)
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 2 if res.get("blocked") else 0
        elif act == "compliance":
            from .shield import compliance as _cmp
            res = _cmp.build_compliance_evidence_pack(m)
            from pathlib import Path as _P
            if getattr(args, "out_json", ""):
                _P(args.out_json).write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
            if getattr(args, "out_html", ""):
                _P(args.out_html).write_text(_cmp.render_compliance_html(res), encoding="utf-8")
            if getattr(args, "out_md", ""):
                _P(args.out_md).write_text(_cmp.render_compliance_markdown(res), encoding="utf-8")
        elif act == "graph":
            from .shield import taint as _tnt
            res = _tnt.get_session_graph(m, session_id=getattr(args, "session", None) or None)
        elif act == "policy":
            from .shield import policy_dsl as _pd
            if getattr(args, "template", ""):
                inp = json.loads(getattr(args, "input_json", "{}") or "{}")
                res = _pd.evaluate_template_by_id(args.template, inp)
            else:
                res = {"ok": True, "count": len(_pd.POLICY_TEMPLATES), "templates": _pd.list_policy_templates()}
        elif act == "proxy":
            from .shield import mcp_proxy as _mp
            cmd_argv = list(getattr(args, "cmd", []) or [])
            if cmd_argv and cmd_argv[0] == "--":
                cmd_argv = cmd_argv[1:]
            if not cmd_argv:
                print(t("Укажите команду MCP-сервера после --", "Pass upstream MCP server command after --"), file=sys.stderr)
                return 2
            # 10.12.2026 (Анкаа, п.1): прокси Щита — тоже работа с PADAM без окна; без принятой Лицензии не запускается.
            from . import terms_gate as _tg_px
            отказ = _tg_px.license_gate_message(m)
            if отказ:
                print(отказ, file=sys.stderr)
                return 2
            px = _mp.McpStdioShieldProxy(m, server_name=getattr(args, "server", "upstream_mcp"), accept_changes=args.accept_changes)
            return px.run_stdio_bridge(cmd_argv)
        elif act == "replay":
            from .shield import policy_replay as _pr
            res = _pr.replay_policy_on_history(
                m,
                rego_source=getattr(args, "rego", "") or None,
                template_id=getattr(args, "template", "") or None,
                limit=int(getattr(args, "limit", 200) or 200),
            )
        elif act == "scan-deps":
            from .shield import slopsquat_guard as _sg
            res = _sg.scan_dependencies_file(args.path)
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 2 if res.get("blocked") else 0
        elif act == "verify-seal":
            from .shield import tamper_seal as _ts
            if getattr(args, "seal_now", False):
                _ts.seal_shield_state(m)
            res = _ts.verify_shield_integrity(m, enforce_lockdown_on_tamper=not getattr(args, "no_lockdown", False))
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 2 if res.get("tampered") else 0
        elif act == "scan-rules":
            from .shield import memory_rules_guard as _mrg
            res = _mrg.scan_rules_directory(args.path)
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 2 if res.get("blocked") else (0 if res.get("complete", True) else 1)      # 1 — просмотрено не всё
        elif act == "scan-media":
            from .shield import multimodal_guard as _mmg
            res = _mmg.inspect_media_file(args.path)
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 2 if res.get("blocked") else 0
        elif act == "aibom":
            from .shield import aibom as _ab
            res = _ab.generate_aibom(args.path, memory=m)
            out_p = getattr(args, "out", "") or ""
            if out_p:
                Path(out_p).write_text(json.dumps(res["bom"], ensure_ascii=False, indent=2), encoding="utf-8")
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
        elif act == "forensics":
            from .shield import forensics as _fr
            rep = _fr.build_forensic_timeline(m, session_id=getattr(args, "session", None) or None)
            if getattr(args, "markdown", False):
                print(_fr.render_forensic_markdown(rep))
            else:
                print(json.dumps(rep, ensure_ascii=False, indent=2))
            return 0
        elif act == "scan-diff":
            from .shield import diff_guard as _dg
            res = _dg.scan_diff_file(args.path)
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 2 if res.get("blocked") else 0
        elif act == "export-policy":
            from .shield import policy_export as _pe
            mcp_cfg = None
            mp = getattr(args, "mcp_file", "") or ""
            if mp:
                mcp_cfg = json.loads(Path(mp).read_text(encoding="utf-8"))
            res = _pe.export_policy_bundle(m, target=getattr(args, "target", "claude_hooks"), mcp_config=mcp_cfg)
            out_p = getattr(args, "out", "") or ""
            if out_p:
                Path(out_p).write_text(res["content"], encoding="utf-8")
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
        elif act == "benchmark":
            from .shield import precision_bench as _pb
            exp_dir = getattr(args, "export_corpus", "") or ""
            if exp_dir:
                res = _pb.export_benchmark_corpus(exp_dir)
                print(json.dumps(res, ensure_ascii=False, indent=2))
                return 0
            c_atk = getattr(args, "custom_attacks", "") or ""
            c_ben = getattr(args, "custom_benign", "") or ""
            if c_atk or c_ben:
                res = _pb.evaluate_custom_jsonl_corpus(attacks_path=c_atk, benign_path=c_ben)
            else:
                res = _pb.run_precision_recall_benchmark(include_pentest=not getattr(args, "benign_only", False))
            md_out = getattr(args, "markdown_report", "") or ""
            if md_out:
                Path(md_out).write_text(_pb.render_verification_receipt_markdown(res), encoding="utf-8")
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
        elif act == "scan-iac":
            from .shield import cloud_iac_guard as _cig
            res = _cig.scan_iac_path(args.path)
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 2 if res.get("blocked") else (0 if res.get("complete", True) else 1)      # 1 — просмотрено не всё
        elif act == "scan-archive":
            from .shield import archive_xxe_guard as _axg
            res = _axg.inspect_archive_file(args.path)
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 2 if res.get("blocked") else 0
        elif act == "attest-verify":
            from .shield import attestation as _att
            res = _att.verify_attestation_chain(m)
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0 if res.get("valid") else 2
        elif act == "key-status":
            from .shield import key_vault as _kv
            print(json.dumps(_kv.get_key_vault_status(), ensure_ascii=False, indent=2))
            return 0
        elif act == "fleet-status":
            from .shield import control_plane as _cp
            print(json.dumps(_cp.get_fleet_status(m), ensure_ascii=False, indent=2))
            return 0
        elif act == "discover":
            from .shield import agent_registry as _ar
            pdirs = [getattr(args, "project_dir", "")] if getattr(args, "project_dir", "") else []
            print(json.dumps(_ar.discover_local_ai_agents(project_dirs=pdirs, include_user_home=not getattr(args, "no_home", False)), ensure_ascii=False, indent=2))
            return 0
        elif act == "registry":
            from .shield import agent_registry as _ar
            print(json.dumps(_ar.list_registered_agents(m), ensure_ascii=False, indent=2))
            return 0
        elif act == "scorecard":
            from .shield import scorecard as _sc
            card = _sc.build_executive_scorecard(m)
            if getattr(args, "markdown", False):
                print(_sc.render_scorecard_markdown(card))
            else:
                print(json.dumps(card, ensure_ascii=False, indent=2))
            return 0
        elif act == "check-all":
            from .shield import pipeline as _pl
            pipe = _pl.ShieldPipeline(m, mode=getattr(args, "mode", "enforce"), session_id=getattr(args, "session", "cli"))
            ph = getattr(args, "phase", "input")
            if ph == "tool":
                res = pipe.inspect_tool_call(
                    getattr(args, "tool", "tool_call"),
                    target=getattr(args, "target", ""),
                    payload=getattr(args, "text", ""),
                    sql=getattr(args, "sql", ""),
                    command=getattr(args, "command", ""),
                )
            elif ph == "output":
                res = pipe.inspect_output(getattr(args, "text", ""))
            else:
                res = pipe.inspect_input(getattr(args, "text", ""))
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 2 if res.get("blocked") else 0
        elif act == "http-proxy":
            from .shield import mcp_http_proxy as _mhp
            gw = _mhp.McpHttpShieldGateway(
                m,
                upstream_url=args.upstream,
                port=int(getattr(args, "port", 8790) or 8790),
                server_id=getattr(args, "server", "http_mcp"),
                allow_private_upstream=bool(getattr(args, "allow_private", False)),
                accept_changes=args.accept_changes,
            )
            host, port = gw.start_background()
            print(json.dumps({"ok": True, "listening": f"http://{host}:{port}", "upstream": args.upstream}, ensure_ascii=False))
            try:
                import time as _t
                while True:
                    _t.sleep(1.0)
            except KeyboardInterrupt:
                gw.stop()
            return 0
        else:
            res = _ash.get_shield_status(m)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    sg = sub.add_parser("guard", help=t("Guard: защита действий агента (включена с запуска)", "Guard: protection of agent actions (on from the start)"))
    sg.add_argument("--json", action="store_true")
    sg.set_defaults(fn=cmd_guard)
    sgs = sg.add_subparsers(dest="guard_cmd")
    for _n, _ru, _en in (("status", "состояние", "status"), ("test", "самопроверка", "self-test"), ("on", "включить", "turn on"),
                         ("off", "выключить (подтверждение владельца в терминале)", "turn off (the owner confirms in the terminal)")):
        _p = sgs.add_parser(_n, help=t(_ru, _en))
        _p.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        _p.set_defaults(fn=cmd_guard)
    _p = sgs.add_parser("queue", help=t("что ждёт вашего решения", "what waits for your decision"))
    _p.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    _p.set_defaults(fn=cmd_guard)
    for _n, _ru, _en in (("approve", "пропустить действие один раз", "let an action through once"),
                         ("reject", "отклонить действие", "reject an action")):
        _p = sgs.add_parser(_n, help=t(_ru, _en))
        _p.add_argument("id")
        _p.set_defaults(fn=cmd_guard)
    _p = sgs.add_parser("setup", help=t("завести отдельный кошелёк и политику платежей", "set up a separate wallet and payment policy"))
    _p.add_argument("--payee", action="append", required=True, help=t("разрешённый получатель (можно несколько раз)", "allowed payee (repeatable)"))
    _p.add_argument("--per-tx", type=int, required=True)
    _p.add_argument("--daily", type=int, required=True)
    _p.add_argument("--monthly", type=int, default=0)
    _p.add_argument("--rpc", default="")
    _p.set_defaults(fn=cmd_guard)
    _p = sgs.add_parser("signer", help=t("служба подписи: status, start, stop", "signing service: status, start, stop"))
    _p.add_argument("op", nargs="?", default="status", choices=["status", "start", "stop"])
    _p.set_defaults(fn=cmd_guard)

    ssh = sub.add_parser("shield", help=t("активный Щит: Kill Switch, гейт исходящих, JS Supply-Chain чекап и Proof Pack", "Agentic Shield: Kill Switch, Outbound Gate, JS Supply-Chain audit & Proof Pack"))
    ssub = ssh.add_subparsers(dest="shield_cmd", required=True)
    ss_st = ssub.add_parser("status", help=t("состояние Щита", "Shield status"))
    ss_st.set_defaults(fn=cmd_shield)
    ss_tr = ssub.add_parser("trip", help=t("включить Kill Switch — остановить действия агентов", "trip the Kill Switch — stop agent actions"))
    ss_tr.add_argument("--reason", default="manual_cli_trip")
    ss_tr.add_argument("--block-writes", action="store_true")
    ss_tr.set_defaults(fn=cmd_shield)
    ss_un = ssub.add_parser("unlock", help=t("снять Kill Switch (нужен --confirm)", "unlock the Kill Switch (needs --confirm)"))
    ss_un.add_argument("--confirm", action="store_true")
    ss_un.set_defaults(fn=cmd_shield)
    ss_ob = ssub.add_parser("check-outbound", help=t("проверить исходящее действие до выполнения", "check an outbound action before it runs"))
    ss_ob.add_argument("--type", dest="action_type", default="action")
    ss_ob.add_argument("--target", default="")
    ss_ob.add_argument("--payload", default="")
    ss_ob.set_defaults(fn=cmd_shield)
    ss_sc = ssub.add_parser("scan-site", help=t("проверить скрипты сайта (цепочка поставок)", "check the scripts of a website (supply chain)"))
    ss_sc.add_argument("url")
    ss_sc.add_argument("--playwright", action="store_true")
    ss_sc.add_argument("--allow-localhost", action="store_true")
    ss_sc.add_argument("--out-html", default="")
    ss_sc.add_argument("--out-sarif", default="")
    ss_sc.set_defaults(fn=cmd_shield)
    ss_sm = ssub.add_parser("scan-mcp", help=t("проверить описание инструментов MCP-сервера, закрепить отпечаток (--pin)", "check the tool manifest of an MCP server, pin its fingerprint (--pin)"))
    ss_sm.add_argument("path")
    ss_sm.add_argument("--server", default="mcp")
    ss_sm.add_argument("--pin", action="store_true")
    ss_sm.set_defaults(fn=cmd_shield)
    ss_pr = ssub.add_parser("profile", help=t("выбрать профиль строгости", "choose the strictness profile"))
    ss_pr.add_argument("profile", choices=["balanced", "strict_fin", "paranoid_airgap"])
    ss_pr.set_defaults(fn=cmd_shield)
    ss_wh = ssub.add_parser("webhook-test", help=t("проверить уведомления через вебхук", "test webhook notifications"))
    ss_wh.add_argument("--format", default="slack")
    ss_wh.add_argument("--send", action="store_true")
    ss_wh.add_argument("--allow-localhost", action="store_true")
    ss_wh.set_defaults(fn=cmd_shield)
    ss_pp = ssub.add_parser("proof-pack", help=t("собрать пакет доказательств", "build the evidence pack"))
    ss_pp.add_argument("--out-json", default="")
    ss_pp.add_argument("--out-html", default="")
    ss_pp.add_argument("--out-md", default="")
    ss_pp.set_defaults(fn=cmd_shield)
    ss_lrn = ssub.add_parser("learn", help=t("режим наблюдения и черновик политики по истории", "shadow mode and a policy draft from history"))
    ss_lrn.add_argument("--mode", choices=["shadow", "enforce"], default="")
    ss_lrn.add_argument("--days", type=int, default=7)
    ss_lrn.add_argument("--out", default="")
    ss_lrn.add_argument("--apply", default="")
    ss_lrn.set_defaults(fn=cmd_shield)
    ss_ins = ssub.add_parser("inspect", help=t("проверить пакет MCP до установки", "inspect an MCP package before installing it"))
    ss_ins.add_argument("path")
    ss_ins.add_argument("--out-sarif", default="")
    ss_ins.set_defaults(fn=cmd_shield)
    ss_pt = ssub.add_parser("pentest", help=t("прогнать локальный набор атак на Щит", "run the local attack set against the Shield"))
    ss_pt.add_argument("--max-vectors", type=int, default=None)
    ss_pt.add_argument("--out-json", default="")
    ss_pt.set_defaults(fn=cmd_shield)
    ss_udb = ssub.add_parser("update-db", help=t("показать или обновить базу сигнатур", "show or update the signature database"))
    ss_udb.add_argument("--source", default="")
    ss_udb.add_argument("--pubkey", default="")
    ss_udb.add_argument("--allow-localhost", action="store_true")
    ss_udb.set_defaults(fn=cmd_shield)
    ss_ms = ssub.add_parser("scan-model", help=t("проверить файл модели на опасный код", "check a model file for unsafe code"))
    ss_ms.add_argument("path")
    ss_ms.set_defaults(fn=cmd_shield)
    ss_cmp = ssub.add_parser("compliance", help=t("собрать материалы для оценки соответствия", "build the compliance evidence pack"))
    ss_cmp.add_argument("--out-json", default="")
    ss_cmp.add_argument("--out-html", default="")
    ss_cmp.add_argument("--out-md", default="")
    ss_cmp.set_defaults(fn=cmd_shield)
    ss_gr = ssub.add_parser("graph", help=t("граф меток данных сессии", "taint graph of a session"))
    ss_gr.add_argument("--session", default="")
    ss_gr.set_defaults(fn=cmd_shield)
    ss_pol = ssub.add_parser("policy", help=t("шаблоны политик и их проверка", "policy templates and their evaluation"))
    ss_pol.add_argument("--template", default="")
    ss_pol.add_argument("--input-json", default="{}")
    ss_pol.set_defaults(fn=cmd_shield)
    ss_px = ssub.add_parser("proxy", help=t("прокси Щита перед MCP-сервером (stdio)", "Shield proxy in front of an MCP server (stdio)"))
    ss_px.add_argument("--accept-changes", action="store_true", help=t("вы сами обновили сервер: принять новые описания инструментов",
                                                                       "you updated the server yourself: accept the new tool descriptions"))
    ss_px.add_argument("--server", default="upstream_mcp")
    ss_px.add_argument("cmd", nargs="*")
    ss_px.set_defaults(fn=cmd_shield)
    ss_rp = ssub.add_parser("replay", help=t("проверить политику на прошлых действиях", "replay a policy against past actions"))
    ss_rp.add_argument("--template", default="")
    ss_rp.add_argument("--rego", default="")
    ss_rp.add_argument("--limit", type=int, default=200)
    ss_rp.set_defaults(fn=cmd_shield)
    ss_sd = ssub.add_parser("scan-deps", help=t("проверить файл зависимостей на поддельные пакеты", "check a dependency file for fake packages"))
    ss_sd.add_argument("path")
    ss_sd.set_defaults(fn=cmd_shield)
    ss_vs = ssub.add_parser("verify-seal", help=t("проверить печать состояния Щита", "verify the seal of the Shield state"))
    ss_vs.add_argument("--seal-now", action="store_true")
    ss_vs.add_argument("--no-lockdown", action="store_true")
    ss_vs.set_defaults(fn=cmd_shield)
    ss_sr = ssub.add_parser("scan-rules", help=t("проверить папку с правилами агентов", "check a folder with agent rules"))
    ss_sr.add_argument("path")
    ss_sr.set_defaults(fn=cmd_shield)
    ss_smd = ssub.add_parser("scan-media", help=t("проверить медиафайл на спрятанные приказы", "check a media file for hidden instructions"))
    ss_smd.add_argument("path")
    ss_smd.set_defaults(fn=cmd_shield)
    ss_ab = ssub.add_parser("aibom", help=t("состав ИИ-проекта (AIBOM)", "bill of materials of an AI project (AIBOM)"))
    ss_ab.add_argument("path")
    ss_ab.add_argument("--out", default="")
    ss_ab.set_defaults(fn=cmd_shield)
    ss_fr = ssub.add_parser("forensics", help=t("хронология событий сессии", "event timeline of a session"))
    ss_fr.add_argument("--session", default="")
    ss_fr.add_argument("--markdown", action="store_true")
    ss_fr.set_defaults(fn=cmd_shield)
    ss_hp = ssub.add_parser("http-proxy", help=t("прокси Щита перед MCP-сервером (HTTP)", "Shield proxy in front of an MCP server (HTTP)"))
    ss_hp.add_argument("--accept-changes", action="store_true", help=t("вы сами обновили сервер: принять новые описания инструментов",
                                                                       "you updated the server yourself: accept the new tool descriptions"))
    ss_hp.add_argument("--upstream", required=True)
    ss_hp.add_argument("--port", type=int, default=8790)
    ss_hp.add_argument("--server", default="http_mcp")
    ss_hp.add_argument("--allow-private", action="store_true")
    ss_hp.set_defaults(fn=cmd_shield)
    ss_sdif = ssub.add_parser("scan-diff", help=t("проверить файл изменений (diff)", "check a diff file"))
    ss_sdif.add_argument("path")
    ss_sdif.set_defaults(fn=cmd_shield)
    ss_exp = ssub.add_parser("export-policy", help=t("выгрузить политику для хуков, CI или Docker", "export the policy for hooks, CI or Docker"))
    ss_exp.add_argument("--target", default="claude_hooks", choices=["claude_hooks", "github_action", "docker_egress", "mcp_wrapper"])
    ss_exp.add_argument("--mcp-file", default="")
    ss_exp.add_argument("--out", default="")
    ss_exp.set_defaults(fn=cmd_shield)
    ss_bm = ssub.add_parser("benchmark", help=t("измерить точность и ложные срабатывания", "measure detection and false positives"))
    ss_bm.add_argument("--benign-only", action="store_true")
    ss_bm.add_argument("--export-corpus", default="")
    ss_bm.add_argument("--custom-attacks", default="")
    ss_bm.add_argument("--custom-benign", default="")
    ss_bm.add_argument("--markdown-report", default="")
    ss_bm.set_defaults(fn=cmd_shield)
    ss_iac = ssub.add_parser("scan-iac", help=t("проверить конфигурацию инфраструктуры", "check infrastructure configuration"))
    ss_iac.add_argument("path")
    ss_iac.set_defaults(fn=cmd_shield)
    ss_arc = ssub.add_parser("scan-archive", help=t("проверить архив до распаковки", "check an archive before unpacking"))
    ss_arc.add_argument("path")
    ss_arc.set_defaults(fn=cmd_shield)
    ss_atv = ssub.add_parser("attest-verify", help=t("проверить цепочку свидетельств", "verify the attestation chain"))
    ss_atv.set_defaults(fn=cmd_shield)
    ss_ks = ssub.add_parser("key-status", help=t("где и как хранится ключ", "where and how the key is stored"))
    ss_ks.set_defaults(fn=cmd_shield)
    ss_fs = ssub.add_parser("fleet-status", help=t("состояние всех узлов", "status of all nodes"))
    ss_fs.set_defaults(fn=cmd_shield)
    ss_dc = ssub.add_parser("discover", help=t("найти ИИ-агентов на этом компьютере", "find AI agents on this computer"))
    ss_dc.add_argument("--project-dir", default="")
    ss_dc.add_argument("--no-home", action="store_true")
    ss_dc.set_defaults(fn=cmd_shield)
    ss_rg = ssub.add_parser("registry", help=t("список зарегистрированных агентов", "list registered agents"))
    ss_rg.set_defaults(fn=cmd_shield)
    ss_scc = ssub.add_parser("scorecard", help=t("сводная оценка защиты", "overall protection scorecard"))
    ss_scc.add_argument("--markdown", action="store_true")
    ss_scc.set_defaults(fn=cmd_shield)
    ss_ca = ssub.add_parser("check-all", help=t("прогнать текст или действие через все проверки", "run a text or an action through every check"))
    ss_ca.add_argument("--phase", default="input", choices=["input", "tool", "output"])
    ss_ca.add_argument("--mode", default="enforce", choices=["enforce", "shadow", "audit"])
    ss_ca.add_argument("--session", default="cli")
    ss_ca.add_argument("--tool", default="tool_call")
    ss_ca.add_argument("--target", default="")
    ss_ca.add_argument("--text", default="")
    ss_ca.add_argument("--sql", default="")
    ss_ca.add_argument("--command", default="")
    ss_ca.set_defaults(fn=cmd_shield)

    # Команды верхнего уровня (padam learn / inspect / pentest / update-db / scan-model)
    def _mk_top_shield(cmd_name: str):
        def _runner(m: Memory, args) -> int:
            args.shield_cmd = cmd_name
            return cmd_shield(m, args)
        return _runner

    p_lrn = sub.add_parser("learn", help=t("режим Shadow-аудита и автогенерация policy.yaml", "Shadow-audit mode & auto-generate policy.yaml"))
    p_lrn.add_argument("--mode", choices=["shadow", "enforce"], default="")
    p_lrn.add_argument("--days", type=int, default=7)
    p_lrn.add_argument("--out", default="")
    p_lrn.add_argument("--apply", default="")
    p_lrn.set_defaults(fn=_mk_top_shield("learn"))

    p_wc = sub.add_parser("web-checklist", help=t("проверить сайт или приложение по 23 пунктам базовой защиты", "check a website or app against 23 basic protection points"))
    p_wc.add_argument("path")
    p_wc.add_argument("--online-deps", action="store_true", help=t("сверить версии npm-пакетов с базой OSV (наружу уходят имена и версии пакетов)", "check npm package versions against OSV (package names and versions leave this machine)"))
    p_wc.add_argument("--json", action="store_true")
    p_wc.set_defaults(fn=_mk_top_shield("web-checklist"))

    p_ins = sub.add_parser("inspect", help=t("AST-сканер исходного кода MCP-сервера до установки", "Static AST scanner for MCP server source code"))
    p_ins.add_argument("path")
    p_ins.add_argument("--out-sarif", default="")
    p_ins.set_defaults(fn=_mk_top_shield("inspect"))

    p_pt = sub.add_parser("pentest", help=t("локальный Red-Team фаззер (встроенный набор атак; самопроверка, а не независимая оценка)", "Local Red-Team fuzzer (built-in attack set; a self-check, not an independent evaluation)"))
    p_pt.add_argument("--max-vectors", type=int, default=None)
    p_pt.add_argument("--out-json", default="")
    p_pt.set_defaults(fn=_mk_top_shield("pentest"))

    p_udb = sub.add_parser("update-db", help=t("одностороннее обновление подписанной базы сигнатур (Zero-Telemetry)", "One-way signed signature DB update (Zero-Telemetry)"))
    p_udb.add_argument("--source", default="")
    p_udb.add_argument("--pubkey", default="")
    p_udb.add_argument("--allow-localhost", action="store_true")
    p_udb.set_defaults(fn=_mk_top_shield("update-db"))

    p_sm = sub.add_parser("scan-model", help=t("сканер весов локальных моделей (.pkl/.pt/.safetensors/.gguf)", "ML supply-chain model scanner (.pkl/.pt/.safetensors/.gguf)"))
    p_sm.add_argument("path")
    p_sm.set_defaults(fn=_mk_top_shield("scan-model"))

    def cmd_chats(m: Memory, args) -> int:
        from pathlib import Path as _P
        from . import chats as _chats
        cact = args.chats_cmd
        if cact == "list":
            res = _chats.list_threads(m, agent_id=args.agent or None, q=args.query or "", include_workers=args.workers, limit=args.limit)
        elif cact == "show":
            res = _chats.get_thread_messages(m, args.thread_id)
        elif cact == "add":
            res = _chats.add_message(m, agent_id=args.agent, role=args.role, content=args.content, thread_id=args.thread_id or None, title=args.title, sync_memory_graph=not args.no_graph_sync)
        elif cact == "import":
            res = _chats.import_chat(m, agent_id=args.agent, title=args.title, path=args.path, sync_memory_graph=not args.no_graph_sync)
        elif cact == "import-history":
            ag_dir = _P(args.antigravity_dir) if args.antigravity_dir else (_P.home() / ".gemini" / "antigravity" / "brain")
            br_dir = _P(args.brain_sessions_dir) if args.brain_sessions_dir else None
            sis_dir = _P(args.sisters_dir) if args.sisters_dir else None
            cc_dir = _P(args.claude_dir) if args.claude_dir else None
            res = _chats.batch_import_history(m, antigravity_root=ag_dir, brain_sessions_dir=br_dir, sisters_dir=sis_dir, claude_projects_dir=cc_dir, include_workers=args.workers, sync_memory_graph=not args.no_graph_sync, max_per_source=args.limit)
        else:
            res = _chats.list_threads(m)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    sch = sub.add_parser("chats", help=t("чистая история чатов с агентами без кода и синхронизация в хронологический граф", "clean per-agent chat history (no code) and timeline graph sync"))
    csub = sch.add_subparsers(dest="chats_cmd", required=True)
    ch_ls = csub.add_parser("list", help=t("список разговоров", "list conversations"))
    ch_ls.add_argument("--agent", default="")
    ch_ls.add_argument("--query", default="")
    ch_ls.add_argument("--workers", action="store_true")
    ch_ls.add_argument("--limit", type=int, default=100)
    ch_ls.set_defaults(fn=cmd_chats)
    ch_sh = csub.add_parser("show", help=t("показать разговор", "show a conversation"))
    ch_sh.add_argument("thread_id")
    ch_sh.set_defaults(fn=cmd_chats)
    ch_ad = csub.add_parser("add", help=t("добавить реплику", "add a message"))
    ch_ad.add_argument("content")
    ch_ad.add_argument("--agent", default="aifa_antigravity")
    ch_ad.add_argument("--role", default="user")
    ch_ad.add_argument("--thread-id", default="")
    ch_ad.add_argument("--title", default="")
    ch_ad.add_argument("--no-graph-sync", action="store_true")
    ch_ad.set_defaults(fn=cmd_chats)
    ch_im = csub.add_parser("import", help=t("загрузить разговор из файла", "import a conversation from a file"))
    ch_im.add_argument("path")
    ch_im.add_argument("--agent", default="aifa_antigravity")
    ch_im.add_argument("--title", default="")
    ch_im.add_argument("--no-graph-sync", action="store_true")
    ch_im.set_defaults(fn=cmd_chats)
    ch_ih = csub.add_parser("import-history", help=t("загрузить историю чатов агентов с этого компьютера", "import agent chat history from this computer"))
    ch_ih.add_argument("--antigravity-dir", default="")
    ch_ih.add_argument("--brain-sessions-dir", default="")
    ch_ih.add_argument("--sisters-dir", default="")
    ch_ih.add_argument("--claude-dir", default="")
    ch_ih.add_argument("--workers", action="store_true")
    ch_ih.add_argument("--limit", type=int, default=300)
    ch_ih.add_argument("--no-graph-sync", action="store_true")
    ch_ih.set_defaults(fn=cmd_chats)

    p_bc = sub.add_parser("bench-compare", help=t("воспроизводимый оффлайн-бенчмарк PADAM vs BM25/Vector/Substring ($0)", "reproducible offline benchmark PADAM vs BM25/Vector/Substring ($0)"))
    p_bc.add_argument("--size", type=int, default=2000, help="200..50000")
    p_bc.add_argument("--seed", type=int, default=42)
    p_bc.add_argument("--out", default="", help="Optional JSON report output path")
    p_bc.add_argument("--json", action="store_true")
    p_bc.set_defaults(fn=cmd_bench_compare)

    a = p.parse_args(argv)
    if отказ := _поверх_памяти(a):
        print(отказ, file=sys.stderr)
        return 2
    if a.fn in (cmd_demo, cmd_seal_status, cmd_seal, cmd_unseal, cmd_setup, cmd_pack_extension, cmd_playground, cmd_badge, cmd_aifa_sec, cmd_bench_compare) or (a.fn is cmd_hooks and getattr(a, 'hooks_cmd', '') in ('install', 'status')):
        try:
            return a.fn(None, a)
        except ОШИБКИ_ЧЕЛОВЕКА as e:
            return _понятная_ошибка(e)
    if a.fn is cmd_hooks:
        from . import hooks as _hooks
        if a.event in _hooks.TOOL_EVENTS and (a.on or config.mcp_hooks_enabled()):
            return _хук_инструмента(a, _hooks)
    from .store import Store
    try:
        mem = Memory(user_id=a.user, store=Store(a.db) if a.db else None)
    except ОШИБКИ_ЧЕЛОВЕКА as e:
        if not (isinstance(e, sqlite3.DatabaseError) and any(с in str(e).lower() for с in ("malformed", "not a database"))):
            return _понятная_ошибка(e)
        отложено = _отложить_испорченную(a)
        if отложено is None:
            return 1
        mem = Memory(user_id=a.user, store=Store(a.db) if a.db else None)
    try:
        return a.fn(mem, a)
    except BrokenPipeError:
        # вывод оборвали через head или less — это нормально
        try:
            sys.stdout.close()
        except Exception:
            pass
        return 0
    except KeyboardInterrupt:
        print(t("\nПрервано.", "\nInterrupted."), file=sys.stderr)
        return 130
    except ОШИБКИ_ЧЕЛОВЕКА as e:
        return _понятная_ошибка(e)
    finally:
        try:
            mem.close()
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
