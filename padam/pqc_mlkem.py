# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Постквантовый гибридный обмен ключами X-Wing (ML-KEM-768 + X25519) по стандарту NIST FIPS 203.

Архитектура выбора движка (поправка приёмки 17.11):
- Если в системе установлена `cryptography >= 48` с нативным `mlkem` (работает в постоянном
  времени на OpenSSL/Rust), используется эталонный движок `cryptography`.
- Если на платформе нет `mlkem` (например Android / Chaquopy с `cryptography 42.0.8`),
  автоматически включается чистая математическая реализация FIPS 203 `PureMLKEM768` на Python.
- Приватный ключ ML-KEM-768 хранится в компактном формате **seed 64 байта** (`d || z` по FIPS 203),
  что делает один и тот же ключ совместимым между эталоном и Python-фолбеком.
  Старый формат 2400 байт (`dk_full`) также поддерживается для полной обратной совместимости.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem as _native_mlkem

    HAS_NATIVE_MLKEM = hasattr(_native_mlkem, "MLKEM768PrivateKey") and hasattr(_native_mlkem, "MLKEM768PublicKey")
    HAS_NATIVE_MLKEM1024 = hasattr(_native_mlkem, "MLKEM1024PrivateKey") and hasattr(_native_mlkem, "MLKEM1024PublicKey")
except Exception:
    _native_mlkem = None  # type: ignore[assignment]
    HAS_NATIVE_MLKEM = False
    HAS_NATIVE_MLKEM1024 = False


_CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"       # Crockford: без I, L, O, U


def human_code(digest: bytes, groups: int = 4) -> str:
    """Код сверки двух устройств: группы по четыре знака, 20 бит в группе.

    25.12.2026: было шесть цифр. Посредник, который подменяет ключи, выбирает свои данные последним и подбирал
    такой же код за секунды. 16 знаков — 80 бит, 24 знака — 120.
    """
    n = int.from_bytes(digest, "big") >> (len(digest) * 8 - groups * 20)
    text = "".join(_CODE_ALPHABET[(n >> (5 * i)) & 31] for i in range(groups * 4 - 1, -1, -1))
    return "-".join(text[i:i + 4] for i in range(0, len(text), 4))


def plain_code(code: str) -> str:
    """Введённый человеком код без дефисов, пробелов и регистра; похожие буквы читаются как цифры."""
    text = "".join(ch for ch in str(code or "").upper() if ch.isascii() and ch.isalnum())
    return text.translate(str.maketrans("OIL", "011"))


def zeroize_buffer(buf: bytearray | memoryview | None) -> None:
    """Явно обнуляет чувствительный буфер секрета в памяти процесса (крипто-гигиена)."""
    if buf is None:
        return
    try:
        for i in range(len(buf)):
            buf[i] = 0
    except Exception:
        pass


def mix_entropy(nbytes: int = 32) -> bytes:
    """Смешивает CSPRNG ОС с несколькими источниками энтропии через SHA3-256."""
    import os
    import time

    n = max(1, int(nbytes))
    out = bytearray()
    ctr = 0
    while len(out) < n:
        raw = os.urandom(32)
        extra = secrets.token_bytes(32)
        t_ns = time.perf_counter_ns().to_bytes(8, "big") + time.process_time_ns().to_bytes(8, "big")
        block = hashlib.sha3_256(raw + extra + t_ns + ctr.to_bytes(4, "big")).digest()
        out.extend(block)
        ctr += 1
    res = bytes(out[:n])
    zeroize_buffer(out)
    return res

Q = 3329
N = 256
K = 3
ETA1 = 2
ETA2 = 2
DU = 10
DV = 4


def _bitrev7(x: int) -> int:
    res = 0
    for _ in range(7):
        res = (res << 1) | (x & 1)
        x >>= 1
    return res


_ZETAS = [pow(17, _bitrev7(i), Q) for i in range(128)]
_GAMMAS = [pow(17, 2 * _bitrev7(i) + 1, Q) for i in range(128)]
_INV_128 = pow(128, Q - 2, Q)  # 3303


def _ntt(f: list[int]) -> list[int]:
    a = list(f)
    k = 1
    length = 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = _ZETAS[k]
            k += 1
            for j in range(start, start + length):
                t = (zeta * a[j + length]) % Q
                a[j + length] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
        length //= 2
    return a


def _inv_ntt(f: list[int]) -> list[int]:
    a = list(f)
    k = 127
    length = 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            zeta = _ZETAS[k]
            k -= 1
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % Q
                a[j + length] = (zeta * (a[j + length] - t)) % Q
        length *= 2
    return [(x * _INV_128) % Q for x in a]


def _multiply_ntts(f: list[int], g: list[int]) -> list[int]:
    h = [0] * 256
    for i in range(128):
        a0, a1 = f[2 * i], f[2 * i + 1]
        b0, b1 = g[2 * i], g[2 * i + 1]
        gamma = _GAMMAS[i]
        h[2 * i] = (a0 * b0 + a1 * b1 * gamma) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def _poly_add(a: list[int], b: list[int]) -> list[int]:
    return [(x + y) % Q for x, y in zip(a, b)]


def _poly_sub(a: list[int], b: list[int]) -> list[int]:
    return [(x - y) % Q for x, y in zip(a, b)]


def _sample_ntt(seed34: bytes) -> list[int]:
    stream = hashlib.shake_128(seed34).digest(840)
    a: list[int] = []
    idx = 0
    while len(a) < 256:
        b0, b1, b2 = stream[idx], stream[idx + 1], stream[idx + 2]
        idx += 3
        d1 = b0 + 256 * (b1 & 0x0F)
        d2 = (b1 >> 4) + 16 * b2
        if d1 < Q:
            a.append(d1)
        if d2 < Q and len(a) < 256:
            a.append(d2)
    return a


def _cbd(buf: bytes, eta: int) -> list[int]:
    bits = []
    for byte in buf:
        for b in range(8):
            bits.append((byte >> b) & 1)
    f = [0] * 256
    for i in range(256):
        x = sum(bits[2 * i * eta + j] for j in range(eta))
        y = sum(bits[2 * i * eta + eta + j] for j in range(eta))
        f[i] = (x - y) % Q
    return f


def _prf(eta: int, sigma: bytes, n_byte: int) -> bytes:
    return hashlib.shake_256(sigma + bytes([n_byte])).digest(64 * eta)


def _byte_encode(f: list[int], d: int) -> bytes:
    bits: list[int] = []
    for x in f:
        val = x % (Q if d == 12 else (1 << d))
        for b in range(d):
            bits.append((val >> b) & 1)
    out = bytearray(32 * d)
    for idx, bit in enumerate(bits):
        if bit:
            out[idx >> 3] |= 1 << (idx & 7)
    return bytes(out)


def _byte_decode(data: bytes, d: int) -> list[int]:
    bits: list[int] = []
    for byte in data:
        for b in range(8):
            bits.append((byte >> b) & 1)
    mod = Q if d == 12 else (1 << d)
    out = [0] * 256
    for i in range(256):
        val = 0
        for b in range(d):
            val |= bits[i * d + b] << b
        if d == 12 and val >= Q:
            raise ValueError(f"ML-KEM-768 coefficient out of range: {val} >= {Q}")
        out[i] = val % mod
    return out


def _compress(f: list[int], d: int) -> list[int]:
    m = 1 << d
    return [(((x % Q) * m + (Q // 2)) // Q) % m for x in f]


def _decompress(f: list[int], d: int) -> list[int]:
    m = 1 << d
    return [((x * Q + (m // 2)) // m) % Q for x in f]


def _kpke_keygen(d_seed: bytes) -> tuple[bytes, bytes]:
    g = hashlib.sha3_512(d_seed + bytes([K])).digest()
    rho, sigma = g[:32], g[32:]
    A = [[_sample_ntt(rho + bytes([j, i])) for j in range(K)] for i in range(K)]
    s = [_ntt(_cbd(_prf(ETA1, sigma, i), ETA1)) for i in range(K)]
    e = [_ntt(_cbd(_prf(ETA1, sigma, K + i), ETA1)) for i in range(K)]
    t = []
    for i in range(K):
        acc = [0] * 256
        for j in range(K):
            acc = _poly_add(acc, _multiply_ntts(A[i][j], s[j]))
        t.append(_poly_add(acc, e[i]))
    ek = b"".join(_byte_encode(ti, 12) for ti in t) + rho
    dk = b"".join(_byte_encode(si, 12) for si in s)
    return ek, dk


def _kpke_encrypt(ek: bytes, m32: bytes, r32: bytes) -> bytes:
    t = [_byte_decode(ek[384 * i : 384 * (i + 1)], 12) for i in range(K)]
    rho = ek[384 * K : 384 * K + 32]
    A = [[_sample_ntt(rho + bytes([j, i])) for j in range(K)] for i in range(K)]
    y = [_ntt(_cbd(_prf(ETA1, r32, i), ETA1)) for i in range(K)]
    e1 = [_cbd(_prf(ETA2, r32, K + i), ETA2) for i in range(K)]
    e2 = _cbd(_prf(ETA2, r32, 2 * K), ETA2)
    u = []
    for j in range(K):
        acc = [0] * 256
        for i in range(K):
            acc = _poly_add(acc, _multiply_ntts(A[i][j], y[i]))
        u.append(_poly_add(_inv_ntt(acc), e1[j]))
    mu = _decompress(_byte_decode(m32, 1), 1)
    v_ntt = [0] * 256
    for i in range(K):
        v_ntt = _poly_add(v_ntt, _multiply_ntts(t[i], y[i]))
    v = _poly_add(_poly_add(_inv_ntt(v_ntt), e2), mu)
    c1 = b"".join(_byte_encode(_compress(ui, DU), DU) for ui in u)
    c2 = _byte_encode(_compress(v, DV), DV)
    return c1 + c2


def _kpke_decrypt(dk: bytes, c: bytes) -> bytes:
    u_len = 32 * DU * K  # 960
    c1, c2 = c[:u_len], c[u_len:]
    u = [_decompress(_byte_decode(c1[32 * DU * i : 32 * DU * (i + 1)], DU), DU) for i in range(K)]
    v = _decompress(_byte_decode(c2, DV), DV)
    s = [_byte_decode(dk[384 * i : 384 * (i + 1)], 12) for i in range(K)]
    acc = [0] * 256
    for i in range(K):
        acc = _poly_add(acc, _multiply_ntts(s[i], _ntt(u[i])))
    w = _poly_sub(v, _inv_ntt(acc))
    return _byte_encode(_compress(w, 1), 1)


class PureMLKEM768PublicKey:
    """Публичный ключ ML-KEM-768 (1184 байта)."""

    def __init__(self, ek: bytes) -> None:
        if len(ek) != 1184:
            raise ValueError(f"ML-KEM-768 public key must be 1184 bytes, got {len(ek)}")
        for i in range(K):
            _byte_decode(ek[384 * i : 384 * (i + 1)], 12)
        self._ek = bytes(ek)

    @classmethod
    def from_public_bytes(cls, data: bytes) -> PureMLKEM768PublicKey:
        return cls(data)

    def public_bytes_raw(self) -> bytes:
        return self._ek

    def encapsulate(self, *, _random_m: bytes | None = None) -> tuple[bytes, bytes]:
        """Возвращает (shared_key_32, ciphertext_1088) по совместимости с cryptography."""
        m = _random_m if _random_m is not None else secrets.token_bytes(32)
        if len(m) != 32:
            raise ValueError("encapsulate randomness m must be 32 bytes")
        h_ek = hashlib.sha3_256(self._ek).digest()
        kr = hashlib.sha3_512(m + h_ek).digest()
        shared_k, r = kr[:32], kr[32:]
        ct = _kpke_encrypt(self._ek, m, r)
        return shared_k, ct


class PureMLKEM768PrivateKey:
    """Приватный ключ ML-KEM-768: компактный seed (64 байта) или полный dk (2400 байт)."""

    def __init__(self, dk_full: bytes, *, seed64: bytes | None = None) -> None:
        if len(dk_full) != 2400:
            raise ValueError(f"ML-KEM-768 internal key must be 2400 bytes, got {len(dk_full)}")
        ek_part = dk_full[1152:2336]
        h_ek_part = dk_full[2336:2368]
        if not hmac.compare_digest(hashlib.sha3_256(ek_part).digest(), h_ek_part):
            raise ValueError("ML-KEM-768 decapsulation key hash mismatch (sha3_256(ek) != h_ek)")
        for i in range(K):
            _byte_decode(dk_full[384 * i : 384 * (i + 1)], 12)
            _byte_decode(ek_part[384 * i : 384 * (i + 1)], 12)
        self._dk = bytes(dk_full)
        self._seed64 = bytes(seed64) if seed64 is not None else None

    @classmethod
    def generate(cls) -> PureMLKEM768PrivateKey:
        seed64 = secrets.token_bytes(64)
        return cls.from_seed_bytes(seed64)

    @classmethod
    def from_seed_bytes(cls, seed64: bytes) -> PureMLKEM768PrivateKey:
        if len(seed64) != 64:
            raise ValueError(f"ML-KEM-768 seed must be 64 bytes, got {len(seed64)}")
        d, z = seed64[:32], seed64[32:]
        ek, dk_pke = _kpke_keygen(d)
        h_ek = hashlib.sha3_256(ek).digest()
        return cls(dk_pke + ek + h_ek + z, seed64=seed64)

    @classmethod
    def from_private_bytes(cls, data: bytes) -> PureMLKEM768PrivateKey:
        """Загружает ключ из 64-байтного seed (предпочтительно) или устаревшего 2400-байтного dk."""
        if len(data) == 64:
            return cls.from_seed_bytes(data)
        if len(data) == 2400:
            return cls(data, seed64=None)
        raise ValueError(f"ML-KEM-768 private key must be 64-byte seed or 2400-byte dk, got {len(data)}")

    def private_bytes_raw(self) -> bytes:
        """Возвращает 64-байтный seed (если доступен) или 2400-байтный dk для совместимости."""
        return self._seed64 if self._seed64 is not None else self._dk

    def full_dk_bytes(self) -> bytes:
        """Возвращает развёрнутый 2400-байтный ключ расшифрования FIPS 203."""
        return self._dk

    def public_key(self) -> PureMLKEM768PublicKey:
        return PureMLKEM768PublicKey(self._dk[1152:2336])

    def decapsulate(self, ciphertext: bytes) -> bytes:
        if len(ciphertext) != 1088:
            raise ValueError(f"ML-KEM-768 ciphertext must be 1088 bytes, got {len(ciphertext)}")
        dk_pke = self._dk[:1152]
        ek = self._dk[1152:2336]
        h_ek = self._dk[2336:2368]
        z = self._dk[2368:2400]
        m_prime = _kpke_decrypt(dk_pke, ciphertext)
        kr_prime = hashlib.sha3_512(m_prime + h_ek).digest()
        k_prime, r_prime = kr_prime[:32], kr_prime[32:]
        k_bar = hashlib.shake_256(z + ciphertext).digest(32)
        c_prime = _kpke_encrypt(ek, m_prime, r_prime)
        if hmac.compare_digest(ciphertext, c_prime):
            return k_prime
        return k_bar


def active_mlkem_backend(*, prefer_native: bool = True) -> str:
    """Сообщает активный движок ML-KEM-768 ('cryptography_native' или 'pure_python_fips203')."""
    if prefer_native and HAS_NATIVE_MLKEM:
        return "cryptography_native"
    return "pure_python_fips203"


def _load_kem_public(mlkem_public: bytes, *, prefer_native: bool = True):
    if len(mlkem_public) != 1184:
        raise ValueError(f"ML-KEM-768 public key must be 1184 bytes, got {len(mlkem_public)}")
    if prefer_native and HAS_NATIVE_MLKEM and _native_mlkem is not None:
        return _native_mlkem.MLKEM768PublicKey.from_public_bytes(mlkem_public), "cryptography_native"
    return PureMLKEM768PublicKey.from_public_bytes(mlkem_public), "pure_python_fips203"


def _load_kem_private(mlkem_private: bytes, *, prefer_native: bool = True):
    """Загружает приватный ключ (64 байта seed -> эталон при наличии; 2400 байт -> PureMLKEM768)."""
    if len(mlkem_private) == 64 and prefer_native and HAS_NATIVE_MLKEM and _native_mlkem is not None:
        return _native_mlkem.MLKEM768PrivateKey.from_seed_bytes(mlkem_private), "cryptography_native"
    return PureMLKEM768PrivateKey.from_private_bytes(mlkem_private), "pure_python_fips203"


XWING_LABEL = b"\x5c\x2e\x2f\x2f\x5e\x5c"  # \.//^\ по draft-connolly-cfrg-xwing-kem


def generate_xwing_keypair(*, prefer_native: bool = True) -> dict[str, bytes | str]:
    """Генерирует пару ключей X-Wing (ML-KEM-768 seed 64B + X25519), выбирая эталон когда доступен."""
    from cryptography.hazmat.primitives.asymmetric import x25519
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

    if prefer_native and HAS_NATIVE_MLKEM and _native_mlkem is not None:
        kem_sk = _native_mlkem.MLKEM768PrivateKey.generate()
        ml_priv = kem_sk.private_bytes_raw()  # 64-байтный seed по FIPS 203
        ml_pub = kem_sk.public_key().public_bytes_raw()
        backend = "cryptography_native"
    else:
        kem_sk = PureMLKEM768PrivateKey.generate()
        ml_priv = kem_sk.private_bytes_raw()  # 64-байтный seed по FIPS 203
        ml_pub = kem_sk.public_key().public_bytes_raw()
        backend = "pure_python_fips203"

    x_sk = x25519.X25519PrivateKey.generate()
    x_pk = x_sk.public_key()
    return {
        "mlkem_private": ml_priv,
        "mlkem_public": ml_pub,
        "x25519_private": x_sk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()),
        "x25519_public": x_pk.public_bytes(Encoding.Raw, PublicFormat.Raw),
        "backend": backend,
    }


def pqc_seal_bytes(
    plaintext: bytes,
    mlkem_public: bytes,
    x25519_public: bytes,
    *,
    prefer_native: bool = True,
) -> dict[str, str]:
    """Запечатывает байты гибридным постквантовым шифром X-Wing (ML-KEM-768 + X25519) + AES-256-GCM."""
    import base64
    from cryptography.hazmat.primitives.asymmetric import x25519
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    kem_pk, backend = _load_kem_public(mlkem_public, prefer_native=prefer_native)
    if len(x25519_public) != 32:
        raise ValueError(f"x25519_public must be 32 bytes, got {len(x25519_public)}")
    ss_kem, ct_kem = kem_pk.encapsulate()

    peer_x_pk = x25519.X25519PublicKey.from_public_bytes(x25519_public)
    eph_x_sk = x25519.X25519PrivateKey.generate()
    eph_x_pk_bytes = eph_x_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ss_x = eph_x_sk.exchange(peer_x_pk)

    combined_buf = bytearray(hashlib.sha3_256(ss_kem + ss_x + eph_x_pk_bytes + x25519_public + XWING_LABEL).digest())
    nonce = secrets.token_bytes(12)
    try:
        ciphertext = AESGCM(bytes(combined_buf)).encrypt(nonce, plaintext, XWING_LABEL)
    finally:
        zeroize_buffer(combined_buf)
    return {
        "scheme": "xwing-mlkem768-x25519-aes256gcm-v1",
        "mlkem_backend": backend,
        "ct_kem_b64": base64.b64encode(ct_kem).decode("ascii"),
        "eph_x25519_b64": base64.b64encode(eph_x_pk_bytes).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
    }


def pqc_open_bytes(
    envelope: dict[str, str],
    mlkem_private: bytes,
    x25519_private: bytes,
    *,
    prefer_native: bool = True,
) -> bytes:
    """Распечатывает конверт X-Wing (читает и 64-байтный seed, и устаревший 2400-байтный dk)."""
    import base64
    from cryptography.hazmat.primitives.asymmetric import x25519
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    if envelope.get("scheme") != "xwing-mlkem768-x25519-aes256gcm-v1":
        raise ValueError(f"Unsupported PQC scheme: {envelope.get('scheme')}")
    ct_kem = base64.b64decode(envelope["ct_kem_b64"])
    eph_x_bytes = base64.b64decode(envelope["eph_x25519_b64"])
    nonce = base64.b64decode(envelope["nonce_b64"])
    ciphertext = base64.b64decode(envelope["ciphertext_b64"])

    kem_sk, _ = _load_kem_private(mlkem_private, prefer_native=prefer_native)
    ss_kem = kem_sk.decapsulate(ct_kem)

    x_sk = x25519.X25519PrivateKey.from_private_bytes(x25519_private)
    x_pk_bytes = x_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ss_x = x_sk.exchange(x25519.X25519PublicKey.from_public_bytes(eph_x_bytes))

    combined_key = bytearray(hashlib.sha3_256(ss_kem + ss_x + eph_x_bytes + x_pk_bytes + XWING_LABEL).digest())
    try:
        return AESGCM(bytes(combined_key)).decrypt(nonce, ciphertext, XWING_LABEL)
    finally:
        zeroize_buffer(combined_key)


def _derive_cascade_keys(ss_total: bytes, transcript_aad: bytes) -> tuple[bytes, bytes]:
    """Выводит два ортогональных 256-битных ключа для каскадного AEAD (AES-256-GCM + ChaCha20-Poly1305)."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    okm = bytearray(
        HKDF(
            algorithm=hashes.SHA3_512(),
            length=64,
            salt=hashlib.sha3_256(transcript_aad).digest(),
            info=b"padam-xwing-cascade-v2|aes256gcm+chacha20poly1305",
        ).derive(ss_total)
    )
    try:
        return bytes(okm[:32]), bytes(okm[32:64])
    finally:
        zeroize_buffer(okm)


def generate_xwing1024_keypair() -> dict[str, bytes | str]:
    """Генерирует постквантовую пару высшего уровня NIST Category 5 (ML-KEM-1024 + X25519)."""
    from cryptography.hazmat.primitives.asymmetric import x25519
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

    if not (HAS_NATIVE_MLKEM1024 and _native_mlkem is not None):
        raise RuntimeError("ML-KEM-1024 (NIST Category 5) requires cryptography>=50 with OpenSSL 3.5+")
    kem_sk = _native_mlkem.MLKEM1024PrivateKey.generate()
    ml_priv = kem_sk.private_bytes_raw()  # 64-байтный seed по FIPS 203
    ml_pub = kem_sk.public_key().public_bytes_raw()  # 1568 байт
    x_sk = x25519.X25519PrivateKey.generate()
    x_pk = x_sk.public_key()
    return {
        "scheme_level": "nist-level-5",
        "mlkem_variant": "ML-KEM-1024",
        "mlkem_private": ml_priv,
        "mlkem_public": ml_pub,
        "x25519_private": x_sk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()),
        "x25519_public": x_pk.public_bytes(Encoding.Raw, PublicFormat.Raw),
        "backend": "cryptography_native_1024",
    }


def pqc_seal_bytes_v2(
    plaintext: bytes,
    mlkem_public: bytes,
    x25519_public: bytes,
    *,
    aad_extra: bytes = b"",
    cascade: bool = True,
    prefer_native: bool = True,
) -> dict[str, str]:
    """Гибридный конверт v2: авто-выбор ML-KEM-1024 (1568 B) или ML-KEM-768 (1184 B) + каскадный AEAD."""
    import base64
    from cryptography.hazmat.primitives.asymmetric import x25519
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    if len(mlkem_public) == 1568:
        if not (HAS_NATIVE_MLKEM1024 and _native_mlkem is not None):
            raise ValueError("ML-KEM-1024 requires native cryptography>=50 backend")
        kem_pk = _native_mlkem.MLKEM1024PublicKey.from_public_bytes(mlkem_public)
        kem_variant = "ML-KEM-1024"
        backend = "cryptography_native_1024"
    elif len(mlkem_public) == 1184:
        kem_pk, backend = _load_kem_public(mlkem_public, prefer_native=prefer_native)
        kem_variant = "ML-KEM-768"
    else:
        raise ValueError(f"Unsupported ML-KEM public key length: {len(mlkem_public)}")

    if len(x25519_public) != 32:
        raise ValueError(f"x25519_public must be 32 bytes, got {len(x25519_public)}")
    ss_kem_b, ct_kem = kem_pk.encapsulate()
    peer_x_pk = x25519.X25519PublicKey.from_public_bytes(x25519_public)
    eph_x_sk = x25519.X25519PrivateKey.generate()
    eph_x_bytes = eph_x_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ss_x_b = eph_x_sk.exchange(peer_x_pk)

    ss_buf = bytearray(hashlib.sha3_512(ss_kem_b + ss_x_b + eph_x_bytes + x25519_public + mlkem_public + XWING_LABEL).digest())
    ctx_hash = hashlib.sha3_256(ct_kem + eph_x_bytes + mlkem_public + x25519_public).digest()
    aad = XWING_LABEL + b"|" + kem_variant.encode("ascii") + b"|" + hashlib.sha3_256(aad_extra).digest() + b"|" + ctx_hash
    nonce1 = mix_entropy(12)
    nonce2 = mix_entropy(12)
    k1 = bytearray()
    k2 = bytearray()
    try:
        key_aes, key_chacha = _derive_cascade_keys(bytes(ss_buf), aad)
        k1.extend(key_aes)
        k2.extend(key_chacha)
        layer1 = AESGCM(bytes(k1)).encrypt(nonce1, plaintext, aad)
        if cascade:
            final_ct = ChaCha20Poly1305(bytes(k2)).encrypt(nonce2, layer1, aad)
            scheme = f"xwing-{kem_variant.lower()}-x25519-cascade-aes256gcm-chacha20-v2"
        else:
            final_ct = layer1
            scheme = f"xwing-{kem_variant.lower()}-x25519-aes256gcm-v2"
    finally:
        zeroize_buffer(ss_buf)
        zeroize_buffer(k1)
        zeroize_buffer(k2)

    return {
        "scheme": scheme,
        "kem_variant": kem_variant,
        "mlkem_backend": backend,
        "cascade": "1" if cascade else "0",
        "ct_kem_b64": base64.b64encode(ct_kem).decode("ascii"),
        "eph_x25519_b64": base64.b64encode(eph_x_bytes).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce1).decode("ascii"),
        "nonce2_b64": base64.b64encode(nonce2).decode("ascii") if cascade else "",
        "ciphertext_b64": base64.b64encode(final_ct).decode("ascii"),
    }


def pqc_open_bytes_v2(
    envelope: dict[str, str],
    mlkem_private: bytes,
    x25519_private: bytes,
    *,
    aad_extra: bytes = b"",
    prefer_native: bool = True,
) -> bytes:
    """Универсальное раскрытие v1 (X-Wing-768) и v2 (ML-KEM-1024/768 + Cascade AES-256-GCM + ChaCha20-Poly1305)."""
    import base64
    from cryptography.hazmat.primitives.asymmetric import x25519
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    scheme = str(envelope.get("scheme") or "")
    if scheme == "xwing-mlkem768-x25519-aes256gcm-v1":
        return pqc_open_bytes(envelope, mlkem_private, x25519_private, prefer_native=prefer_native)
    if not scheme.startswith("xwing-ml-kem-") or not scheme.endswith("-v2"):
        raise ValueError(f"Unsupported PQC v2 scheme: {scheme}")

    ct_kem = base64.b64decode(envelope["ct_kem_b64"])
    eph_x_bytes = base64.b64decode(envelope["eph_x25519_b64"])
    nonce1 = base64.b64decode(envelope["nonce_b64"])
    cascade = str(envelope.get("cascade") or "1") == "1" and "cascade" in scheme
    nonce2 = base64.b64decode(envelope["nonce2_b64"]) if cascade else b""
    final_ct = base64.b64decode(envelope["ciphertext_b64"])

    if "ml-kem-1024" in scheme or len(ct_kem) == 1568:
        if not (HAS_NATIVE_MLKEM1024 and _native_mlkem is not None):
            raise ValueError("ML-KEM-1024 decapsulation requires native cryptography>=50")
        kem_sk = _native_mlkem.MLKEM1024PrivateKey.from_seed_bytes(mlkem_private)
        mlkem_pub_bytes = kem_sk.public_key().public_bytes_raw()
        kem_variant = "ML-KEM-1024"
    else:
        kem_sk, _ = _load_kem_private(mlkem_private, prefer_native=prefer_native)
        mlkem_pub_bytes = kem_sk.public_key().public_bytes_raw()
        kem_variant = "ML-KEM-768"

    ss_kem_b = kem_sk.decapsulate(ct_kem)
    x_sk = x25519.X25519PrivateKey.from_private_bytes(x25519_private)
    x_pk_bytes = x_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ss_x_b = x_sk.exchange(x25519.X25519PublicKey.from_public_bytes(eph_x_bytes))

    ss_buf = bytearray(hashlib.sha3_512(ss_kem_b + ss_x_b + eph_x_bytes + x_pk_bytes + mlkem_pub_bytes + XWING_LABEL).digest())
    ctx_hash = hashlib.sha3_256(ct_kem + eph_x_bytes + mlkem_pub_bytes + x_pk_bytes).digest()
    aad = XWING_LABEL + b"|" + kem_variant.encode("ascii") + b"|" + hashlib.sha3_256(aad_extra).digest() + b"|" + ctx_hash
    k1 = bytearray()
    k2 = bytearray()
    try:
        key_aes, key_chacha = _derive_cascade_keys(bytes(ss_buf), aad)
        k1.extend(key_aes)
        k2.extend(key_chacha)
        layer1 = ChaCha20Poly1305(bytes(k2)).decrypt(nonce2, final_ct, aad) if cascade else final_ct
        return AESGCM(bytes(k1)).decrypt(nonce1, layer1, aad)
    finally:
        zeroize_buffer(ss_buf)
        zeroize_buffer(k1)
        zeroize_buffer(k2)


def self_test_xwing_roundtrip(*, prefer_native: bool = True) -> dict[str, Any]:
    """Криптографический KAT-самотест связки X-Wing (ML-KEM-768 + X25519 + AES-256-GCM)."""
    import time as _t

    t0 = _t.perf_counter_ns()
    kp = generate_xwing_keypair(prefer_native=prefer_native)
    probe = b"padam-xwing-kat-" + secrets.token_bytes(16)
    env = pqc_seal_bytes(probe, bytes(kp["mlkem_public"]), bytes(kp["x25519_public"]), prefer_native=prefer_native)
    sk_ml = bytearray(bytes(kp["mlkem_private"]))
    sk_x = bytearray(bytes(kp["x25519_private"]))
    try:
        opened = pqc_open_bytes(env, bytes(sk_ml), bytes(sk_x), prefer_native=prefer_native)
        roundtrip_ok = (len(opened) == len(probe)) and hashlib.sha3_256(opened).digest() == hashlib.sha3_256(probe).digest()
    finally:
        zeroize_buffer(sk_ml)
        zeroize_buffer(sk_x)
    return {
        "ok": bool(roundtrip_ok),
        "backend": str(kp.get("backend") or "unknown"),
        "scheme": str(env.get("scheme") or ""),
        "elapsed_ms": round((_t.perf_counter_ns() - t0) / 1e6, 2),
    }
