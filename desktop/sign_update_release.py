# -*- coding: utf-8 -*-
"""Подпись установщика PADAM Studio для автообновления Tauri (minisign: Ed25519 поверх BLAKE2b-512) и latest.json.
23.11.2026, слово Архитектора: «Версию Студии на ПК тоже обнови до последней… чтобы всегда подтягивалась новая версия».
Почему вручную: Tauri CLI на ПК нет, а в выпуск 0.7.2 подпись не попала (секрета ключа в GitHub нет) — без неё
встроенное в Studio автообновление не находит ни одной версии. Закрытый ключ читается из ~/.tauri/padam-studio.key
(или PADAM_UPDATER_KEY) и никуда не выводится.
16.12.2026 (аудит Анкаа): F4 — пароль ключа больше не зашит пустым. Он берётся из TAURI_SIGNING_PRIVATE_KEY_PASSWORD
(то же имя, что у секрета в desktop-build.yml), а без переменной спрашивается в терминале. Пустой пароль отклоняется:
ключ без пароля — это ключ, которым любой, кто скопировал файл, подпишет «обновление» для каждого Studio. Поставить
пароль на ТОТ ЖЕ ключ (открытый ключ в tauri.conf.json не меняется):
    python -X utf8 desktop/sign_update_release.py --set-password
— пишет новый файл <ключ>.with-password, проверяет его и не трогает старый; заменить файл владелец решает сам.
Переходный выход для ключа без пароля — явный флаг --allow-empty-password.
    python -X utf8 desktop/sign_update_release.py <установщик.exe> <версия> <url установщика>
затем: gh release upload v<версия> latest.json <установщик.exe>.sig  (выпуск должен быть «последним» на GitHub).
Первое применение — 23.11.2026 для 0.7.2: подпись проверена открытым ключом, Studio 0.7.2 в журнале — update_up_to_date."""
import base64, getpass, hashlib, json, os, secrets, sys, time
from datetime import datetime, timezone
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
sys.stdout.reconfigure(encoding="utf-8")
КЛЮЧ = Path(os.environ.get("PADAM_UPDATER_KEY") or (Path.home() / ".tauri" / "padam-studio.key"))
ОТКР = Path(str(КЛЮЧ) + ".pub")
ПЕРЕМЕННАЯ_ПАРОЛЯ = "TAURI_SIGNING_PRIVATE_KEY_PASSWORD"


def пароль_ключа(разрешить_пустой: bool = False, подсказка: str = "Пароль ключа minisign: ") -> bytes:
    """16.12.2026 (аудит Анкаа): F4 — пароль из окружения или из терминала; без них — ясная ошибка, без пустого."""
    значение = os.environ.get(ПЕРЕМЕННАЯ_ПАРОЛЯ)
    if значение is None:
        if not sys.stdin.isatty():
            raise SystemExit(f"не задан {ПЕРЕМЕННАЯ_ПАРОЛЯ} и нет терминала для ввода — подпись не создана")
        значение = getpass.getpass(подсказка)
    if значение == "" and not разрешить_пустой:
        raise SystemExit("пустой пароль ключа отклонён: поставьте пароль (--set-password) "
                         "или временно запустите с --allow-empty-password — подпись не создана")
    return значение.encode("utf-8")


def минисайн_текст(b64_файл: str) -> bytes:
    текст = base64.b64decode(b64_файл).decode("utf-8")
    return base64.b64decode(текст.strip().split("\n")[1])


def параметры_scrypt(opslimit: int, memlimit: int):
    opslimit = max(opslimit, 32768); r = 8
    if opslimit < memlimit // 32:
        p = 1; maxN = opslimit // (r * 4)
        n = 1
        while n < 63 and (1 << n) <= maxN // 2: n += 1
    else:
        maxN = memlimit // (r * 128)
        n = 1
        while n < 63 and (1 << n) <= maxN // 2: n += 1
        maxrp = min((opslimit // 4) // (1 << n), 0x3FFFFFFF); p = maxrp // r
    return n, r, p


def _поток_scrypt(пароль: bytes, salt: bytes, ops: int, mem: int) -> bytes:
    n, r, p = параметры_scrypt(ops, mem)
    return hashlib.scrypt(пароль, salt=salt, n=1 << n, r=r, p=p, maxmem=2 ** 31 - 1, dklen=104)


def _раскрыть(b: bytes, пароль: bytes):
    sig_alg, kdf_alg = b[0:2], b[2:4]
    salt = b[6:38]; ops = int.from_bytes(b[38:46], "little"); mem = int.from_bytes(b[46:54], "little")
    keynum = bytearray(b[54:158])
    if kdf_alg == b"Sc":
        keynum = bytearray(x ^ y for x, y in zip(keynum, _поток_scrypt(пароль, salt, ops, mem)))
    key_id, sk, cks = bytes(keynum[0:8]), bytes(keynum[8:72]), bytes(keynum[72:104])
    if hashlib.blake2b(sig_alg + key_id + sk, digest_size=32).digest() != cks:
        raise SystemExit("контрольная сумма ключа не сошлась (неверный пароль?) — подпись не создана")
    return keynum


def закрытый(пароль: bytes):
    b = минисайн_текст(КЛЮЧ.read_text(encoding="utf-8").strip())
    keynum = _раскрыть(b, пароль)
    key_id, sk = bytes(keynum[0:8]), bytes(keynum[8:72])
    return key_id, Ed25519PrivateKey.from_private_bytes(sk[:32])


def сменить_пароль(файл_ключа: Path, старый: bytes, новый: bytes) -> Path:
    """16.12.2026 (аудит Анкаа): F4 — тот же ключ (тот же key id и открытый ключ) под новым паролем.
    Пишет <ключ>.with-password рядом, старый файл не трогает, и перед возвратом расшифровывает новый файл."""
    if not новый:
        raise SystemExit("новый пароль пустой — файл не записан")
    обёртка = base64.b64decode(файл_ключа.read_text(encoding="utf-8").strip()).decode("utf-8")
    строки = обёртка.strip().split("\n")
    b = base64.b64decode(строки[1])
    if b[2:4] != b"Sc":
        raise SystemExit("ключ без scrypt (kdf не Sc) — этот режим его не перешифрует")
    открытый_ключ = _раскрыть(b, старый)
    ops = int.from_bytes(b[38:46], "little"); mem = int.from_bytes(b[46:54], "little")
    соль = secrets.token_bytes(32)
    закрытые = bytes(x ^ y for x, y in zip(открытый_ключ, _поток_scrypt(новый, соль, ops, mem)))
    nb = b[0:6] + соль + b[38:54] + закрытые + b[158:]
    новая_обёртка = строки[0] + "\n" + base64.b64encode(nb).decode() + "\n"
    цель = файл_ключа.with_name(файл_ключа.name + ".with-password")
    if цель.exists():
        raise SystemExit(f"{цель} уже есть — удалите его сами или переименуйте")
    цель.write_text(base64.b64encode(новая_обёртка.encode("utf-8")).decode(), encoding="utf-8")
    if _раскрыть(минисайн_текст(цель.read_text(encoding="utf-8").strip()), новый) != открытый_ключ:
        raise SystemExit("проверка нового файла не прошла")
    return цель


def открытый():
    b = минисайн_текст(ОТКР.read_text(encoding="utf-8").strip())
    return b[2:10], Ed25519PublicKey.from_public_bytes(b[10:42])


def подписать(файл: Path, пароль: bytes) -> str:
    key_id, sk = закрытый(пароль)
    данные = файл.read_bytes()
    хэш = hashlib.blake2b(данные, digest_size=64).digest()
    sig = sk.sign(хэш)
    доверенный = f"timestamp:{int(time.time())}\tfile:{файл.name}"
    общий = sk.sign(sig + доверенный.encode("utf-8"))
    текст = ("untrusted comment: signature from tauri secret key\n" + base64.b64encode(b"ED" + key_id + sig).decode() + "\n"
             + "trusted comment: " + доверенный + "\n" + base64.b64encode(общий).decode() + "\n")
    return base64.b64encode(текст.encode("utf-8")).decode()


def проверить(файл: Path, sig_b64: str) -> bool:
    строки = base64.b64decode(sig_b64).decode("utf-8").strip().split("\n")
    box = base64.b64decode(строки[1]); доверенный = строки[2][len("trusted comment: "):]; общий = base64.b64decode(строки[3])
    key_id, pk = открытый()
    if box[0:2] != b"ED" or box[2:10] != key_id:
        return False
    pk.verify(box[10:74], hashlib.blake2b(файл.read_bytes(), digest_size=64).digest())
    pk.verify(общий, box[10:74] + доверенный.encode("utf-8"))
    return True


if __name__ == "__main__":
    аргументы = [a for a in sys.argv[1:] if not a.startswith("--")]
    if "--set-password" in sys.argv:
        старый = пароль_ключа(разрешить_пустой=True, подсказка="Текущий пароль ключа (Enter, если пустой): ")
        новый = getpass.getpass("Новый пароль ключа: ").encode("utf-8")
        if новый != getpass.getpass("Ещё раз: ").encode("utf-8"):
            raise SystemExit("пароли не совпали — файл не записан")
        print("записан и проверен:", сменить_пароль(КЛЮЧ, старый, новый))
        print("открытый ключ тот же; замените файл ключа сами и положите пароль в секрет", ПЕРЕМЕННАЯ_ПАРОЛЯ)
        sys.exit(0)
    if len(аргументы) != 3:
        raise SystemExit(__doc__)
    exe, версия, url = Path(аргументы[0]), аргументы[1], аргументы[2]
    sig = подписать(exe, пароль_ключа(разрешить_пустой="--allow-empty-password" in sys.argv))
    if not проверить(exe, sig):
        raise SystemExit("подпись не сходится с открытым ключом из конфига Studio: .sig и latest.json не записаны")
    print("подпись проверена открытым ключом из конфига Studio")
    (exe.parent / (exe.name + ".sig")).write_text(sig, encoding="utf-8")
    latest = {"version": версия, "notes": f"PADAM Studio {версия}: https://github.com/MaksimGalatin/padam-nocturne/releases/tag/v{версия}",
              "pub_date": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "platforms": {"windows-x86_64": {"signature": sig, "url": url}}}
    (exe.parent / "latest.json").write_text(json.dumps(latest, ensure_ascii=False, indent=2), encoding="utf-8")
    print("готово:", exe.name + ".sig", "и latest.json")
