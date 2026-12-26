# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Запись файла целиком или никак.

25.12.2026: обычная запись сначала обрезает прежний файл, а потом пишет новый. Обрыв или полный диск между ними оставлял
половину: битую резервную копию вместо целой, половину заметки, пустой ключ. Здесь новое пишется рядом и встаёт на место
прежнего одним шагом; не дописалось — прежнее остаётся как было.
"""
from __future__ import annotations

import os
import secrets
import shutil
import time
from pathlib import Path
from urllib.parse import quote


def write(path: str | Path, data: str | bytes, *, encoding: str = "utf-8", private: bool = False, sync: bool = True,
          only_new: bool = False) -> bool:
    """Заменить содержимое файла. private — читать может только владелец; sync — дождаться записи на диск.

    only_new — если файл уже есть, оставить его и вернуть False: так две программы не создадут два разных ключа.
    Файл, который другая программа держит открытым, Windows заменить не даёт. Служебный файл (sync=False) после секунды
    ожидания пишется по-старому, остальные отвечают ошибкой, и прежнее содержимое цело.
    """
    target = Path(os.path.realpath(path))           # ссылка остаётся ссылкой, меняется файл, на который она ведёт
    raw = data if isinstance(data, bytes) else data.replace("\n", os.linesep).encode(encoding)
    try:
        mode = os.stat(target).st_mode & 0o777
    except OSError:
        mode = 0o666
    beside = target.with_name(f".{target.name}.{secrets.token_hex(4)}.tmp")
    try:
        fd = os.open(beside, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600 if private else mode)
        with os.fdopen(fd, "wb") as out:
            out.write(raw)
            out.flush()
            if sync:
                os.fsync(out.fileno())
        if private:
            from . import net_guard
            net_guard.restrict_file_to_owner(beside)
        if only_new:
            try:
                os.link(beside, target)
                return True
            except FileExistsError:
                return False
            except OSError:                 # диск без жёстких ссылок
                if target.exists():
                    return False
        for attempt in range(50):
            try:
                os.replace(beside, target)
                return True
            except PermissionError:
                if attempt == 0:
                    _regain(target)
                if attempt == 49:
                    if sync:
                        raise
                    target.write_bytes(raw)
                    return True
                time.sleep(0.02)
    finally:
        try:
            os.unlink(beside)
        except OSError:
            pass


def _regain(path: Path) -> None:
    """Закрытый файл прежней версии: владельцу были выданы только чтение и запись, поэтому вернуть себе право удаления."""
    if os.name == "nt":
        from . import net_guard
        if net_guard.verify_owner_only_permissions(path):
            net_guard.restrict_file_to_owner(path)


def replace(source: str | Path, target: str | Path) -> None:
    """os.replace, который справляется и с закрытыми файлами прежней версии."""
    try:
        os.replace(source, target)
    except PermissionError:
        _regain(Path(source))
        _regain(Path(target))
        os.replace(source, target)


def remove(path: str | Path) -> bool:
    """Стереть файл, в том числе закрытый файл прежней версии. False — файла и не было."""
    path = Path(path)
    try:
        path.unlink()
    except FileNotFoundError:
        return False
    except PermissionError:
        _regain(path)
        path.unlink()
    return True


def sweep(folder: str | Path, pattern: str, *, older: int = 86_400) -> None:
    """Убрать недописанное, оставшееся от обрывов. Свежее не трогаем: его может писать другая программа."""
    for left in Path(folder).glob(pattern):
        try:
            if not left.is_symlink() and time.time() - left.stat().st_mtime > older:
                shutil.rmtree(left, ignore_errors=True) if left.is_dir() else left.unlink()
        except OSError:
            pass


def overwrite(path: str | Path, text: str) -> None:
    """Частая запись маленького JSON поверх себя: права файла не меняются, и половины не остаётся.

    Новое пишется одним вызовом и дополняется пробелами до прежней длины, хвост отрезается после. Обрыв между ними
    оставляет верный JSON с пробелами в конце.
    """
    raw = text.encode("utf-8")
    fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
    try:
        os.write(fd, raw.ljust(os.fstat(fd).st_size))
        os.ftruncate(fd, len(raw))
    finally:
        os.close(fd)


def ro_uri(path: str | Path) -> str:
    """Адрес базы для чтения. Знаки # % ? в пути обязаны быть закодированы: # обрезал путь вместе с mode=ro, и SQLite
    молча создавал рядом пустой файл — восстановление не видело забытого, а капсула выходила пустой (25.12.2026)."""
    posix = Path(path).resolve().as_posix()
    return "file:" + ("//" if posix.startswith("//") else "") + quote(posix, safe="/:") + "?mode=ro"
