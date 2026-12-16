"""Готовит desktop/tauri/runtime для пакетов macOS и Linux: свой Python, зависимости и код PADAM.

До 16.12.2026 в эти пакеты клался только код padam: без установленного Python и `pip install padam-nocturne` окно
оставалось на заставке. Здесь берётся переносимая сборка CPython (python-build-standalone) через uv — uv сверяет её
контрольную сумму, — в неё ставятся те же зависимости, что в установщик Windows, и рядом кладётся код PADAM.

Запуск из корня репозитория на целевой системе:  python3 desktop/stage_unix_runtime.py deb appimage
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TAURI = ROOT / "desktop" / "tauri"
PY = "3.14"
DEPS = ["numpy>=1.24", "requests>=2.33.0", "cryptography>=50.0.0", "pypdf>=5.1"]
# Не нужны серверу: окна Tk, тесты, заголовки. Без них пакет заметно меньше.
DROP = ("include", "share", "lib/pkgconfig", "lib/itcl*", "lib/tcl*", "lib/tk*", "lib/thread*",
        "lib/python3.*/test", "lib/python3.*/idlelib", "lib/python3.*/tkinter", "lib/python3.*/turtledemo",
        "lib/python3.*/ensurepip", "lib/python3.*/lib-dynload/_tkinter*", "lib/python3.*/config-*")


def sync_version(targets: list[str]) -> str:
    ver = re.search(r'^__version__\s*=\s*"([^"]+)"', (ROOT / "padam" / "__init__.py").read_text(encoding="utf-8"),
                    re.M).group(1)
    conf_path = TAURI / "tauri.conf.json"
    conf = json.loads(conf_path.read_text(encoding="utf-8"))
    conf["version"] = ver
    conf["bundle"]["targets"] = targets
    conf["bundle"]["createUpdaterArtifacts"] = bool(os.environ.get("TAURI_SIGNING_PRIVATE_KEY"))
    conf_path.write_text(json.dumps(conf, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    cargo = TAURI / "Cargo.toml"
    txt = re.sub(r'(?m)^version\s*=\s*"[^"]+"', f'version = "{ver}"', cargo.read_text(encoding="utf-8"), count=1)
    cargo.write_text(txt, encoding="utf-8")
    return ver


def stage() -> pathlib.Path:
    rt = TAURI / "runtime"
    if rt.exists():
        shutil.rmtree(rt)
    (rt / "app").mkdir(parents=True)
    store = TAURI / "target" / "python-dist"
    subprocess.run(["uv", "python", "install", PY, "--install-dir", str(store), "--no-bin"], check=True)
    # uv кладёт рядом и ссылку cpython-3.14-…, и саму папку cpython-3.14.N-…
    homes = [d for d in store.glob(f"cpython-{PY}*") if d.is_dir() and not d.is_symlink()]
    assert len(homes) == 1, homes
    dst = rt / "python"
    shutil.copytree(homes[0], dst, symlinks=True)
    for pattern in DROP:
        for victim in dst.glob(pattern):
            shutil.rmtree(victim) if victim.is_dir() and not victim.is_symlink() else victim.unlink()
    # Сборщик Tauri копирует файлы, а не ссылки: остаётся один исполняемый файл python3 вместо нескольких копий.
    body = (dst / "bin" / "python3").resolve().read_bytes()
    shutil.rmtree(dst / "bin")
    (dst / "bin").mkdir()
    exe = dst / "bin" / "python3"
    exe.write_bytes(body)
    exe.chmod(0o755)
    for link in [f for f in dst.rglob("*") if f.is_symlink()]:
        target = link.resolve()
        link.unlink()
        if target.is_file():
            shutil.copy2(target, link)
    site = next(dst.glob("lib/python3.*/site-packages"))
    for old in site.iterdir():                                  # pip внутри пакета не нужен
        shutil.rmtree(old) if old.is_dir() else old.unlink()
    for mark in dst.glob("lib/python3.*/EXTERNALLY-MANAGED"):
        mark.unlink()
    subprocess.run(["uv", "pip", "install", "--no-cache", "--python", str(exe), "--target", str(site), *DEPS], check=True)
    for tests in [d for d in site.rglob("tests") if d.is_dir()]:
        shutil.rmtree(tests, ignore_errors=True)
    (site / "padam_app.pth").write_text("../../../../app\n", encoding="ascii")
    app = rt / "app" / "padam"
    shutil.copytree(ROOT / "padam", app, ignore=shutil.ignore_patterns("__pycache__"))
    (app / "aifa_security").mkdir(exist_ok=True)
    for f in (ROOT / "benchmarks" / "aifa_security").glob("*.py"):
        shutil.copy2(f, app / "aifa_security" / f.name)
    for cache in list(rt.rglob("__pycache__")):
        shutil.rmtree(cache)
    return exe


def main() -> None:
    ver = sync_version(sys.argv[1:] or ["deb", "appimage"])
    exe = stage()
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    out = subprocess.run([str(exe), "-c", "import padam.api, numpy, cryptography, sqlite3, ssl, sys; "
                                          "print(padam.api.__file__, sys.version)"],
                         check=True, capture_output=True, text=True, env=env, cwd="/").stdout.strip()
    assert str(TAURI / "runtime" / "app") in out.replace("lib/python3.14/site-packages/../../../../app", "x") \
        or "app/padam/api.py" in out, out
    size = sum(f.stat().st_size for f in (TAURI / "runtime").rglob("*") if f.is_file())
    print(f"runtime ready: PADAM {ver}; {out}; {size / 1e6:.0f} MB")


if __name__ == "__main__":
    main()
