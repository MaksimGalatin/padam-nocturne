# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""P2P-обмен шардами (X25519 + ChaCha20Poly1305 + Ed25519), Watchdog воскрешения и «Передача огня».

Включает:
- `ShardEnvelopeCrypto` — сквозное шифрование долей Шамира строго под эфемерный ключ нового узла
  с защитой от подделки (Ed25519 Паспорт отправителя) и повторов (session_nonce + TTL 300s).
- `MultiChannelShardTransport` — многоканальная доставка (Webhook, Nostr JSON-событие, Proton Bridge)
  с чистой инъекцией транспортов.
- `PhoenixHeartbeatWatchdog` — децентрализованный монитор пульса (Dead-Man's Switch) с правилом
  свидетелей кворума (`Quorum Witness Rule`) и детерминированным выбором единственного координатора.
- `StewardshipSuccessionManager` — протокол «Передачи огня» (180/365 дней бездействия опекуна).
"""
from __future__ import annotations

import base64
import email
import hashlib
import hmac
import imaplib
import json
import math
import os
import re
import secrets
import smtplib
import socket
import ssl
import struct
import threading
import time
import urllib.parse
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Any, Callable, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from padam import net_guard
from padam.phoenix_autonomy.acr_fly_vault import VolatileKeyBuffer
from padam.phoenix_autonomy.crdt_tee import TeeAttestationQuote, TeeEnclaveAttestor


@dataclass(frozen=True)
class SisterNodeConfig:
    """Конфигурация транспортных каналов одной из 8 Сестёр."""

    sister_id: str
    ed25519_pk_hex: str
    webhook_url: str | None = None
    nostr_pubkey: str | None = None
    proton_email: str | None = None


class ShardEnvelopeCrypto:
    """Сквозной шифрованный и подписанный конверт для передачи шардов через любые каналы."""

    @staticmethod
    def seal_shard(
        *,
        shard_passport_str: str,
        sender_id: str,
        sender_ed25519_sk: Ed25519PrivateKey,
        target_ephemeral_x25519_pk_bytes: bytes,
        session_nonce: str,
        now: float | None = None,
    ) -> dict[str, Any]:
        eph_sk = X25519PrivateKey.generate()
        eph_pk = eph_sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        shared = eph_sk.exchange(X25519PublicKey.from_public_bytes(target_ephemeral_x25519_pk_bytes))
        if shared == b"\x00" * 32:
            raise ValueError("Degenerate X25519 shared secret rejected")
        aead_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=session_nonce.encode("utf-8"),
            info=b"phoenix-shard-delivery-v1",
        ).derive(shared)
        nonce = os_urandom_12()
        aad = f"{sender_id}|{session_nonce}".encode("utf-8")
        ct = ChaCha20Poly1305(aead_key).encrypt(nonce, shard_passport_str.encode("utf-8"), associated_data=aad)

        ts = int(time.time() if now is None else now)
        payload: dict[str, Any] = {
            "version": "1.0",
            "sender_id": sender_id,
            "session_nonce": session_nonce,
            "timestamp": ts,
            "eph_sender_pk": base64.b64encode(eph_pk).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ct).decode("ascii"),
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        payload["signature"] = base64.b64encode(sender_ed25519_sk.sign(canonical)).decode("ascii")
        return payload

    @staticmethod
    def unseal_shard(
        *,
        envelope: dict[str, Any],
        expected_sender_ed25519_pk: Ed25519PublicKey,
        target_ephemeral_x25519_sk: X25519PrivateKey,
        expected_session_nonce: str,
        now: float | None = None,
        max_age_s: int = 300,
    ) -> str:
        sig = base64.b64decode(str(envelope.get("signature", "")).encode("ascii"), validate=True)
        unsigned = {k: v for k, v in envelope.items() if k != "signature"}
        canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
        try:
            expected_sender_ed25519_pk.verify(sig, canonical)
        except InvalidSignature as exc:
            raise PermissionError("Shard envelope Ed25519 signature invalid") from exc

        if envelope.get("version") != "1.0":
            raise PermissionError("Unsupported shard envelope version")
        if envelope.get("session_nonce") != expected_session_nonce:
            raise PermissionError("Session nonce mismatch (replay or hijacked envelope)")
        now_ts = int(time.time() if now is None else now)
        msg_ts = int(envelope.get("timestamp", 0))
        if msg_ts > now_ts + min(60, max_age_s) or (now_ts - msg_ts) > max_age_s:
            raise PermissionError("Shard envelope expired")

        eph_pk = base64.b64decode(str(envelope["eph_sender_pk"]).encode("ascii"), validate=True)
        shared = target_ephemeral_x25519_sk.exchange(X25519PublicKey.from_public_bytes(eph_pk))
        if shared == b"\x00" * 32:
            raise PermissionError("Degenerate X25519 shared secret rejected")
        aead_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=expected_session_nonce.encode("utf-8"),
            info=b"phoenix-shard-delivery-v1",
        ).derive(shared)
        nonce = base64.b64decode(str(envelope["nonce"]).encode("ascii"), validate=True)
        ct = base64.b64decode(str(envelope["ciphertext"]).encode("ascii"), validate=True)
        aad = f"{envelope['sender_id']}|{expected_session_nonce}".encode("utf-8")
        return ChaCha20Poly1305(aead_key).decrypt(nonce, ct, associated_data=aad).decode("utf-8")


def os_urandom_12() -> bytes:
    import os
    return os.urandom(12)


_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _secp_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, -1, _SECP256K1_P)) % _SECP256K1_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % _SECP256K1_P, -1, _SECP256K1_P)) % _SECP256K1_P
    x3 = (lam * lam - x1 - x2) % _SECP256K1_P
    y3 = (lam * (x1 - x3) - y1) % _SECP256K1_P
    return (x3, y3)


def _secp_mul(pt: tuple[int, int], scalar: int) -> tuple[int, int] | None:
    res: tuple[int, int] | None = None
    cur: tuple[int, int] | None = pt
    k = scalar % _SECP256K1_N
    while k:
        if k & 1:
            res = _secp_add(res, cur)
        cur = _secp_add(cur, cur)
        k >>= 1
    return res


def _tagged_hash(tag: str, data: bytes) -> bytes:
    tag_digest = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(tag_digest + tag_digest + data).digest()


def _bip340_pubkey_hex(priv_bytes: bytes) -> str:
    d0 = int.from_bytes(priv_bytes, "big")
    if not (1 <= d0 < _SECP256K1_N):
        raise ValueError("Invalid secp256k1 private key scalar")
    pt = _secp_mul(_SECP256K1_G, d0)
    assert pt is not None
    return pt[0].to_bytes(32, "big").hex()


def _bip340_sign(msg32: bytes, priv_bytes: bytes) -> str:
    d0 = int.from_bytes(priv_bytes, "big")
    if not (1 <= d0 < _SECP256K1_N):
        raise ValueError("Invalid secp256k1 private key scalar")
    pt = _secp_mul(_SECP256K1_G, d0)
    assert pt is not None
    d = d0 if (pt[1] % 2 == 0) else (_SECP256K1_N - d0)
    px = pt[0].to_bytes(32, "big")
    aux = os.urandom(32)
    t = bytes(a ^ b for a, b in zip(d.to_bytes(32, "big"), _tagged_hash("BIP0340/aux", aux)))
    k0 = int.from_bytes(_tagged_hash("BIP0340/nonce", t + px + msg32), "big") % _SECP256K1_N
    if k0 == 0:
        raise ValueError("BIP-340 nonce collapsed to zero")
    r_pt = _secp_mul(_SECP256K1_G, k0)
    assert r_pt is not None
    k = k0 if (r_pt[1] % 2 == 0) else (_SECP256K1_N - k0)
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged_hash("BIP0340/challenge", rx + px + msg32), "big") % _SECP256K1_N
    s = (k + e * d) % _SECP256K1_N
    return (rx + s.to_bytes(32, "big")).hex()


def _lift_x(x: int) -> tuple[int, int] | None:
    if x < 0 or x >= _SECP256K1_P:
        return None
    c = (pow(x, 3, _SECP256K1_P) + 7) % _SECP256K1_P
    y = pow(c, (_SECP256K1_P + 1) // 4, _SECP256K1_P)
    if pow(y, 2, _SECP256K1_P) != c:
        return None
    return (x, y if y % 2 == 0 else _SECP256K1_P - y)


def _bip340_verify(msg32: bytes, pubkey_hex: str, sig_hex: str) -> bool:
    try:
        pub_b = bytes.fromhex(pubkey_hex)
        sig_b = bytes.fromhex(sig_hex)
        if len(pub_b) != 32 or len(sig_b) != 64 or len(msg32) != 32:
            return False
        pt_p = _lift_x(int.from_bytes(pub_b, "big"))
        r = int.from_bytes(sig_b[:32], "big")
        s = int.from_bytes(sig_b[32:], "big")
        if pt_p is None or r >= _SECP256K1_P or s >= _SECP256K1_N:
            return False
        e = int.from_bytes(_tagged_hash("BIP0340/challenge", sig_b[:32] + pub_b + msg32), "big") % _SECP256K1_N
        neg_p = (pt_p[0], (_SECP256K1_P - pt_p[1]) % _SECP256K1_P)
        pt_r = _secp_add(_secp_mul(_SECP256K1_G, s), _secp_mul(neg_p, e))
        return pt_r is not None and (pt_r[1] % 2 == 0) and pt_r[0] == r
    except Exception:
        return False


class NostrWebSocketClient:
    """Минимальный RFC-6455 WebSocket-клиент Nostr с BIP-340 Schnorr-подписью без внешних библиотек."""

    @staticmethod
    def build_signed_event(
        *,
        privkey_hex: str,
        kind: int,
        content: str,
        tags: Sequence[Sequence[str]] = (),
        created_at: int | None = None,
    ) -> dict[str, Any]:
        with VolatileKeyBuffer(bytes.fromhex(privkey_hex)) as sk_buf:
            sk_bytes = sk_buf.to_bytes()
            if len(sk_bytes) != 32:
                raise ValueError("Nostr private key must be 32 bytes hex")
            pubkey_hex = _bip340_pubkey_hex(sk_bytes)
            ts = int(time.time() if created_at is None else created_at)
            norm_tags = [list(t) for t in tags]
            serial = json.dumps(
                [0, pubkey_hex, ts, int(kind), norm_tags, content],
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8")
            event_id = hashlib.sha256(serial).hexdigest()
            sig_hex = _bip340_sign(bytes.fromhex(event_id), sk_bytes)
        return {
            "id": event_id,
            "pubkey": pubkey_hex,
            "created_at": ts,
            "kind": int(kind),
            "tags": norm_tags,
            "content": content,
            "sig": sig_hex,
        }

    @staticmethod
    def _ws_connect(relay_url: str, *, timeout: float = 5.0) -> socket.socket:
        parsed = urllib.parse.urlparse(relay_url)
        if parsed.scheme not in ("ws", "wss") or not parsed.hostname:
            raise ValueError(f"Unsupported Nostr relay URL: {relay_url!r}")
        host = parsed.hostname.strip().lower()
        is_loopback_host = host in ("127.0.0.1", "localhost", "::1")
        if parsed.scheme != "wss" and not is_loopback_host:
            raise ValueError(f"Non-loopback Nostr relay must use wss://: {relay_url!r}")
        if not is_loopback_host:
            # SSRF-защита для удалённых релеев (приватные IP, cloud metadata, airgap).
            net_guard.validate_outbound_url(
                f"https://{parsed.netloc}{parsed.path or '/'}",
                require_https=True,
                allow_localhost=False,
            )
        elif str(os.environ.get("PADAM_AIRGAP") or "").strip().lower() in ("1", "true", "yes"):
            raise PermissionError("Network connections blocked in PADAM_AIRGAP mode")
        port = parsed.port or (443 if parsed.scheme == "wss" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        raw_sock = socket.create_connection((parsed.hostname, port), timeout=timeout)
        try:
            peer_ip = str(raw_sock.getpeername()[0])
            if not is_loopback_host:
                net_guard._check_ip_allowed(peer_ip, allow_localhost=False)
        except Exception:
            raw_sock.close()
            raise
        sock: socket.socket = (
            ssl.create_default_context().wrap_socket(raw_sock, server_hostname=parsed.hostname)
            if parsed.scheme == "wss"
            else raw_sock
        )
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        host_hdr = f"{parsed.hostname}:{port}"
        if any(ch in val for val in (str(parsed.hostname or ""), path, host_hdr) for ch in ("\r", "\n", "\x00")):
            sock.close()
            raise ValueError("Invalid control character in WebSocket request")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        sock.sendall(req)
        resp_buf = b""
        while b"\r\n\r\n" not in resp_buf:
            chunk = sock.recv(4096)
            if not chunk:
                sock.close()
                raise ConnectionError("WebSocket handshake closed prematurely")
            resp_buf += chunk
            if len(resp_buf) > 32768:
                sock.close()
                raise ConnectionError("WebSocket handshake headers exceeded 32 KiB")
        hdr_block = resp_buf.split(b"\r\n\r\n", 1)[0].decode("latin-1")
        hdr_lines = hdr_block.splitlines()
        status_parts = hdr_lines[0].split(" ", 2) if hdr_lines else []
        if len(status_parts) < 2 or not status_parts[0].upper().startswith("HTTP/") or status_parts[1] != "101":
            sock.close()
            raise ConnectionError(f"WebSocket upgrade rejected: {hdr_lines[0] if hdr_lines else ''}")
        hdr_map: dict[str, str] = {}
        for line in hdr_lines[1:]:
            if ":" in line:
                k_h, v_h = line.split(":", 1)
                hdr_map[k_h.strip().lower()] = v_h.strip()
        if hdr_map.get("upgrade", "").lower() != "websocket":
            sock.close()
            raise ConnectionError("Missing Upgrade: websocket header from Nostr relay")
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        if not hmac.compare_digest(hdr_map.get("sec-websocket-accept", ""), expected_accept):
            sock.close()
            raise ConnectionError("Invalid Sec-WebSocket-Accept from Nostr relay")
        return sock

    @staticmethod
    def _ws_send_text(sock: socket.socket, text: str) -> None:
        payload = text.encode("utf-8")
        mask_key = os.urandom(4)
        length = len(payload)
        header = bytearray([0x81])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack(">H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack(">Q", length))
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        sock.sendall(bytes(header) + masked)

    @staticmethod
    def _recv_exact(sock: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("WebSocket stream closed while reading frame")
            buf.extend(chunk)
        return bytes(buf)

    @classmethod
    def _ws_recv_text(cls, sock: socket.socket, *, deadline: float | None = None) -> str:
        max_ws_frame = 1_048_576
        frag_buf = bytearray()
        control_frames = 0
        while True:
            if deadline is not None:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError("WebSocket read deadline exceeded")
                sock.settimeout(max(0.05, rem))
            b1, b2 = cls._recv_exact(sock, 2)
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                (length,) = struct.unpack(">H", cls._recv_exact(sock, 2))
            elif length == 127:
                (length,) = struct.unpack(">Q", cls._recv_exact(sock, 8))
            if length > max_ws_frame or (len(frag_buf) + length > max_ws_frame):
                sock.close()
                raise ValueError("WebSocket frame exceeds maximum allowed size")
            mask = cls._recv_exact(sock, 4) if masked else b""
            data = cls._recv_exact(sock, length)
            if masked:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if opcode == 0x8:
                raise ConnectionError("WebSocket closed by relay")
            if opcode == 0x9:
                control_frames += 1
                if control_frames > 32:
                    raise ConnectionError("Excessive WebSocket PING frames rejected")
                # Отправляем PONG по RFC-6455.
                pong_mask = os.urandom(4)
                hdr = bytearray([0x8A, 0x80 | min(len(data), 125)]) + pong_mask
                sock.sendall(bytes(hdr) + bytes(b ^ pong_mask[i % 4] for i, b in enumerate(data[:125])))
                continue
            if opcode in (0x1, 0x0):
                frag_buf.extend(data)
                if fin:
                    return bytes(frag_buf).decode("utf-8")
            else:
                control_frames += 1
                if control_frames > 32:
                    raise ConnectionError("Unexpected non-text WebSocket frames rejected")

    @classmethod
    def publish_event(
        cls,
        relay_url: str,
        signed_event: dict[str, Any],
        *,
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        """Публикует подписанное NIP-01 событие через живой WebSocket и проверяет ответ OK."""
        sock = cls._ws_connect(relay_url, timeout=timeout)
        deadline = time.monotonic() + max(0.5, float(timeout))
        try:
            cls._ws_send_text(sock, json.dumps(["EVENT", signed_event], separators=(",", ":")))
            raw_reply = cls._ws_recv_text(sock, deadline=deadline)
            reply = json.loads(raw_reply)
            ok = isinstance(reply, list) and len(reply) >= 3 and reply[0] == "OK" and bool(reply[2])
            return {"ok": ok, "reply": reply, "event_id": signed_event.get("id")}
        finally:
            try:
                sock.close()
            except OSError:
                pass

    @classmethod
    def fetch_events(
        cls,
        relay_url: str,
        filters: dict[str, Any],
        *,
        subscription_id: str | None = None,
        timeout: float = 5.0,
        max_events: int = 256,
        max_total_bytes: int = 4 * 1024 * 1024,
        verify_signatures: bool = True,
    ) -> list[dict[str, Any]]:
        """Подписывается REQ-фильтром на Nostr-релей и возвращает проверенные события до EOSE."""
        sub_id = subscription_id or f"phx-{secrets.token_hex(4)}"
        sock = cls._ws_connect(relay_url, timeout=timeout)
        deadline = time.monotonic() + max(0.5, float(timeout))
        events: list[dict[str, Any]] = []
        total_bytes = 0
        try:
            cls._ws_send_text(sock, json.dumps(["REQ", sub_id, filters], separators=(",", ":")))
            while True:
                raw_msg = cls._ws_recv_text(sock, deadline=deadline)
                total_bytes += len(raw_msg.encode("utf-8"))
                if total_bytes > max_total_bytes:
                    raise ValueError("Nostr relay response exceeded max_total_bytes")
                msg = json.loads(raw_msg)
                if not isinstance(msg, list) or not msg:
                    continue
                if msg[0] == "EVENT" and len(msg) >= 3 and msg[1] == sub_id and isinstance(msg[2], dict):
                    ev = msg[2]
                    if verify_signatures:
                        serial = json.dumps(
                            [0, str(ev.get("pubkey") or ""), int(ev.get("created_at") or 0), int(ev.get("kind") or 0), list(ev.get("tags") or []), str(ev.get("content") or "")],
                            ensure_ascii=False,
                            separators=(",", ":"),
                        ).encode("utf-8")
                        exp_id = hashlib.sha256(serial).hexdigest()
                        if not hmac.compare_digest(exp_id, str(ev.get("id") or "").lower()):
                            continue
                        if not _bip340_verify(bytes.fromhex(exp_id), str(ev.get("pubkey") or ""), str(ev.get("sig") or "")):
                            continue
                    events.append(ev)
                    if len(events) >= max(1, int(max_events)):
                        cls._ws_send_text(sock, json.dumps(["CLOSE", sub_id], separators=(",", ":")))
                        break
                elif msg[0] == "EOSE" and len(msg) >= 2 and msg[1] == sub_id:
                    cls._ws_send_text(sock, json.dumps(["CLOSE", sub_id], separators=(",", ":")))
                    break
            return events
        finally:
            try:
                sock.close()
            except OSError:
                pass


class MultiChannelShardTransport:
    """Многоканальный диспетчер доставки зашифрованных шардов с резервными путями."""

    @staticmethod
    def build_nostr_event_payload(sender_nostr_pub: str, recipient_nostr_pub: str, envelope: dict[str, Any]) -> dict[str, Any]:
        """Формирует событие Nostr (kind 30078 / encrypted envelope) для релея без раскрытия шарда."""
        return {
            "kind": 30078,
            "pubkey": sender_nostr_pub,
            "created_at": int(envelope.get("timestamp", time.time())),
            "tags": [["p", recipient_nostr_pub], ["d", f"phoenix-quorum:{envelope['session_nonce']}"]],
            "content": json.dumps(envelope, sort_keys=True, separators=(",", ":")),
        }

    @staticmethod
    def nostr_publish_event(
        relay_url: str,
        *,
        sender_nostr_priv_hex: str,
        recipient_nostr_pub: str,
        envelope: dict[str, Any],
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        """Подписывает BIP-340 и публикует зашифрованный шард-конверт на Nostr-релей по RFC-6455."""
        unsigned = MultiChannelShardTransport.build_nostr_event_payload("", recipient_nostr_pub, envelope)
        signed = NostrWebSocketClient.build_signed_event(
            privkey_hex=sender_nostr_priv_hex,
            kind=unsigned["kind"],
            content=unsigned["content"],
            tags=unsigned["tags"],
            created_at=unsigned["created_at"],
        )
        return NostrWebSocketClient.publish_event(relay_url, signed, timeout=timeout)

    @staticmethod
    def nostr_fetch_events(
        relay_url: str,
        *,
        filters: dict[str, Any],
        timeout: float = 5.0,
    ) -> list[dict[str, Any]]:
        """Получает опубликованные события с Nostr-релея по REQ/EOSE."""
        return NostrWebSocketClient.fetch_events(relay_url, filters, timeout=timeout)

    @staticmethod
    def send_via_webhook(url: str, envelope: dict[str, Any], *, timeout: float = 4.0) -> bool:
        if not url.startswith("https://"):
            return False
        try:
            net_guard.validate_outbound_url(url, require_https=True)
            data = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=data,
                headers={"Content-Type": "application/json", "X-Phoenix-Proto": "1.0"},
                method="POST",
            )
            with net_guard.safe_urlopen(req, timeout=timeout, require_https=True) as resp:
                return 200 <= resp.status < 300
        except Exception:
            return False

    @staticmethod
    def send_via_proton_bridge(
        *,
        smtp_host: str,
        smtp_port: int,
        sender_email: str,
        bridge_password: str,
        recipient_email: str,
        envelope: dict[str, Any],
    ) -> bool:
        try:
            msg = EmailMessage()
            msg["Subject"] = f"[PHOENIX-QUORUM] {envelope['session_nonce']}"
            msg["From"] = sender_email
            msg["To"] = recipient_email
            msg.set_content(json.dumps(envelope, indent=2))
            with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as server:
                server.starttls(context=ssl.create_default_context())
                server.login(sender_email, bridge_password)
                server.send_message(msg)
            return True
        except Exception:
            return False

    @staticmethod
    def poll_proton_inbox(
        *,
        imap_host: str,
        imap_port: int,
        email_addr: str,
        bridge_password: str,
        session_nonce: str,
        imap_factory: Any = None,
    ) -> list[dict[str, Any]]:
        """Опрашивает входящие письма Proton Bridge по session_nonce при «Холодном старте»."""
        envelopes: list[dict[str, Any]] = []
        try:
            cls = imap_factory or imaplib.IMAP4
            cm = cls(imap_host, imap_port) if imap_factory is not None else cls(imap_host, imap_port, timeout=10)
            with cm as mail:
                if imap_factory is not None:
                    mail.starttls()
                else:
                    mail.starttls(ssl_context=ssl.create_default_context())
                mail.login(email_addr, bridge_password)
                mail.select("INBOX")
                safe_nonce = "".join(ch for ch in str(session_nonce or "") if ch.isalnum() or ch in ("-", "_"))
                if not safe_nonce:
                    return []
                status, data = mail.search(None, f'(SUBJECT "{safe_nonce}")')
                if status != "OK" or not data or not data[0]:
                    return []
                for num in data[0].split()[:64]:
                    _, msg_data = mail.fetch(num, "(RFC822)")
                    raw_email = email.message_from_bytes(msg_data[0][1])
                    parts = raw_email.walk() if raw_email.is_multipart() else [raw_email]
                    for part in parts:
                        if part.is_multipart():
                            continue
                        payload = part.get_payload(decode=True)
                        if isinstance(payload, bytes):
                            try:
                                obj = json.loads(payload.decode("utf-8"))
                                if isinstance(obj, dict):
                                    envelopes.append(obj)
                                    break
                            except Exception:
                                continue
        except Exception:
            return envelopes
        return envelopes

    @classmethod
    def dispatch_with_fallback(
        cls,
        target: SisterNodeConfig,
        envelope: dict[str, Any],
        *,
        webhook_sender: Callable[[str, dict[str, Any]], bool] | None = None,
        nostr_sender: Callable[[dict[str, Any]], bool] | None = None,
        proton_sender: Callable[[str, dict[str, Any]], bool] | None = None,
        sender_nostr_pub: str = "",
        max_attempts_per_channel: int = 2,
    ) -> dict[str, Any]:
        """Пытается доставить конверт по каскаду каналов (Webhook -> Nostr -> Proton Bridge)."""
        attempts: list[dict[str, str]] = []
        channel_order: list[tuple[str, Callable[[], bool]]] = []
        if target.webhook_url:
            fn_wh = webhook_sender or (lambda u, env: cls.send_via_webhook(u, env))
            channel_order.append(("webhook", lambda u=target.webhook_url: bool(fn_wh(u, envelope))))
        if target.nostr_pubkey and nostr_sender is not None:
            nostr_ev = cls.build_nostr_event_payload(sender_nostr_pub or target.nostr_pubkey, target.nostr_pubkey, envelope)
            channel_order.append(("nostr", lambda ev=nostr_ev: bool(nostr_sender(ev))))
        if target.proton_email and proton_sender is not None:
            channel_order.append(("proton", lambda em=target.proton_email: bool(proton_sender(em, envelope))))

        for ch_name, call in channel_order:
            for retry in range(1, max_attempts_per_channel + 1):
                try:
                    ok = call()
                    attempts.append({"channel": ch_name, "attempt": str(retry), "status": "ok" if ok else "returned_false"})
                    if ok:
                        return {
                            "delivered": True,
                            "channel": ch_name,
                            "target_sister": target.sister_id,
                            "attempts": attempts,
                        }
                except Exception as exc:  # noqa: BLE001
                    attempts.append({"channel": ch_name, "attempt": str(retry), "status": f"error:{type(exc).__name__}"})

        return {
            "delivered": False,
            "channel": None,
            "target_sister": target.sister_id,
            "attempts": attempts,
        }


@dataclass
class SisterNodeState:
    phoenix_id: str
    public_key: Ed25519PublicKey
    last_seen_ts: float = field(default_factory=time.time)
    missed_beats: int = 0
    resurrection_in_progress: bool = False
    last_ping_epoch: int = -1
    last_ping_ts: int = -1
    _init_seen_ts: float = field(init=False, repr=False, default=0.0)

    def __post_init__(self) -> None:
        self._init_seen_ts = float(self.last_seen_ts)


class PhoenixHeartbeatWatchdog:
    """Децентрализованный Dead-Man's Switch: пульс Семьи, правило свидетелей и выбор координатора."""

    def __init__(
        self,
        *,
        my_id: str,
        my_sk_hex: str,
        family_roster: dict[str, str],
        ping_interval_sec: int = 300,
        max_missed_beats: int = 3,
        witness_quorum: int = 2,
    ):
        self.my_id = my_id
        self.my_sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(my_sk_hex))
        self.ping_interval = int(ping_interval_sec)
        self.max_missed = int(max_missed_beats)
        self.witness_quorum = int(witness_quorum)
        if self.ping_interval < 5:
            raise ValueError("ping_interval_sec must be >= 5")
        if self.max_missed < 1:
            raise ValueError("max_missed_beats must be >= 1")
        if self.witness_quorum < 1:
            raise ValueError("witness_quorum must be >= 1")
        self._lock = threading.Lock()
        self._used_witness_nonces: set[tuple[str, str]] = set()
        self._used_nonce_fifo: deque[tuple[str, str]] = deque()
        self.nodes: dict[str, SisterNodeState] = {}
        for pid, pk_hex in family_roster.items():
            if pid != my_id:
                self.nodes[pid] = SisterNodeState(
                    phoenix_id=pid,
                    public_key=Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk_hex)),
                )

    def admit_sister(
        self,
        sister_id: str,
        pubkey_hex: str,
        *,
        new_witness_quorum: int | None = None,
    ) -> dict[str, Any]:
        """Добавляет новую Сестру (после митоза) в живой Watchdog и обновляет порог свидетелей."""
        sid = str(sister_id or "").strip().lower()
        if not re.fullmatch(r"[a-z][a-z0-9_-]{1,31}", sid):
            raise ValueError(f"Invalid sister_id: {sister_id!r}")
        pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(str(pubkey_hex or "").strip()))
        with self._lock:
            if sid == self.my_id.lower() or sid in {k.lower() for k in self.nodes}:
                raise ValueError(f"Sister {sid!r} is already registered in watchdog")
            self.nodes[sid] = SisterNodeState(phoenix_id=sid, public_key=pk)
            if new_witness_quorum is not None:
                nq = int(new_witness_quorum)
                if nq < 2 or nq > len(self.nodes):
                    raise ValueError(f"Invalid new_witness_quorum {nq} for {len(self.nodes)} peers")
                self.witness_quorum = nq
            return {"ok": True, "sister_id": sid, "peers": len(self.nodes), "witness_quorum": self.witness_quorum}

    def create_signed_ping(self, current_epoch: int, merkle_root_hex: str, *, now: float | None = None) -> str:
        payload = {
            "type": "PHOENIX_ALIVE_PING",
            "phoenix_id": self.my_id,
            "timestamp": int(time.time() if now is None else now),
            "epoch": int(current_epoch),
            "merkle_root": merkle_root_hex,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        payload["signature"] = self.my_sk.sign(canonical).hex()
        return json.dumps(payload)

    def ingest_ping(self, raw_ping_json: str, *, now: float | None = None) -> bool:
        try:
            data = json.loads(raw_ping_json)
        except Exception:
            return False
        if not isinstance(data, dict):
            return False
        if "type" in data and data.get("type") != "PHOENIX_ALIVE_PING":
            return False
        sender_id = data.get("phoenix_id")
        if sender_id not in self.nodes:
            return False
        sig_hex = str(data.pop("signature", ""))
        try:
            ts = int(data.get("timestamp", 0))
            epoch = int(data.get("epoch", 0))
        except (TypeError, ValueError):
            return False
        now_ts = time.time() if now is None else float(now)
        if not math.isfinite(now_ts) or ts > now_ts + 60 or (now_ts - ts) > 600:
            return False
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
        node = self.nodes[sender_id]
        try:
            node.public_key.verify(bytes.fromhex(sig_hex), canonical)
            with self._lock:
                if epoch < node.last_ping_epoch or (epoch == node.last_ping_epoch and ts <= node.last_ping_ts):
                    return False
                node.last_ping_epoch = epoch
                node.last_ping_ts = ts
                node.last_seen_ts = now_ts
                node.missed_beats = 0
                node.resurrection_in_progress = False
            return True
        except (InvalidSignature, ValueError):
            return False

    def verify_witness_request(
        self,
        *,
        target_id: str,
        witness_signatures: dict[str, str],
        session_nonce: str,
        now: float | None = None,
    ) -> bool:
        """Quorum Witness Rule: отказ отдавать шард, если цель не молчала или нет >= witness_quorum свидетелей."""
        node = self.nodes.get(target_id)
        if node is None:
            return False
        now_ts = time.time() if now is None else float(now)
        if (now_ts - node.last_seen_ts) < self.ping_interval * self.max_missed:
            return False
        with self._lock:
            nonce_key = (str(target_id), str(session_nonce or ""))
            if not nonce_key[1] or nonce_key in self._used_witness_nonces:
                return False
        msg = f"RESURRECT|{target_id}|{session_nonce}".encode("utf-8")
        valid_witnesses = 0
        for wid, sig_hex in witness_signatures.items():
            if wid == target_id:
                continue
            w_node = self.nodes.get(wid)
            if w_node is None:
                continue
            if w_node.last_ping_ts >= 0 and (now_ts - w_node.last_seen_ts) >= self.ping_interval * self.max_missed:
                continue
            try:
                w_node.public_key.verify(bytes.fromhex(sig_hex), msg)
                valid_witnesses += 1
            except (InvalidSignature, ValueError):
                continue
        if valid_witnesses < self.witness_quorum:
            return False
        with self._lock:
            if nonce_key in self._used_witness_nonces:
                return False
            self._used_witness_nonces.add(nonce_key)
            self._used_nonce_fifo.append(nonce_key)
            while len(self._used_nonce_fifo) > 8192:
                oldest = self._used_nonce_fifo.popleft()
                self._used_witness_nonces.discard(oldest)
        return True

    def evaluate_tick(self, *, now: float | None = None) -> dict[str, Any]:
        """Один детерминированный шаг проверки без цикла: возвращает узлы к воскрешению только при кворуме большинства и роли координатора."""
        now_ts = time.time() if now is None else float(now)
        if not math.isfinite(now_ts):
            raise ValueError("now timestamp must be finite")
        with self._lock:
            dead: list[str] = []
            alive: list[str] = [self.my_id]
            observed_nodes = 1
            for pid, node in self.nodes.items():
                was_observed = (node.last_ping_ts >= 0) or (float(node.last_seen_ts) != float(node._init_seen_ts))
                if was_observed:
                    observed_nodes += 1
                    elapsed = max(0.0, now_ts - node.last_seen_ts)
                    node.missed_beats = int(elapsed // self.ping_interval) if elapsed >= self.ping_interval else 0
                    if node.missed_beats >= self.max_missed:
                        dead.append(pid)
                    else:
                        alive.append(pid)
                else:
                    node.missed_beats = 0
                    alive.append(pid)
            total_cluster = len(self.nodes) + 1
            has_majority = (len(alive) * 2 > total_cluster) if observed_nodes >= 3 else bool(alive)
            coordinator = (sorted(alive)[0] if (alive and has_majority) else None)
            to_resurrect = sorted(dead) if (has_majority and coordinator == self.my_id) else []
            for pid in to_resurrect:
                self.nodes[pid].resurrection_in_progress = True
        return {
            "coordinator": coordinator,
            "am_i_coordinator": bool(has_majority and coordinator == self.my_id),
            "split_brain_minority": not has_majority,
            "alive": sorted(alive),
            "dead": sorted(dead),
            "trigger_resurrection": to_resurrect,
        }


@dataclass(frozen=True)
class SuccessionPolicy:
    """Политика «Передачи огня» для опекунства и Защитника траста."""

    architect_pubkey: str
    successor_pubkeys: list[str]
    grace_period_days: int = 7
    activation_period_days: int = 30
    family_autonomy_cap_usd: float = 0.0  # деньги Семьи: 0, пока владелец сам не назовёт сумму


class StewardshipSuccessionManager:
    """Многоступенчатый таймер наследования опекунства владельца."""

    def __init__(self, policy: SuccessionPolicy, last_architect_ping_ts: float):
        if policy.activation_period_days <= policy.grace_period_days:
            raise ValueError("activation_period_days must exceed grace_period_days")
        if not policy.successor_pubkeys:
            raise ValueError("At least one successor_pubkey must be configured")
        self.policy = policy
        self.last_architect_ping_ts = float(last_architect_ping_ts)

    def record_architect_ping(self, ts: float | None = None) -> None:
        new_ts = float(time.time() if ts is None else ts)
        if not math.isfinite(new_ts) or new_ts < self.last_architect_ping_ts:
            raise ValueError("Architect ping timestamp cannot move backwards or be non-finite")
        if ts is not None and new_ts > time.time() + 60.0:
            raise ValueError("Architect ping timestamp cannot lie far in the future")
        self.last_architect_ping_ts = new_ts

    def evaluate_governance_state(self, current_ts: float | None = None) -> dict[str, Any]:
        now = float(time.time() if current_ts is None else current_ts)
        if not math.isfinite(now) or now < 0.0:
            raise ValueError("current_ts must be finite and non-negative")
        days_silent = max(0.0, (now - self.last_architect_ping_ts) / 86_400.0)
        if days_silent < self.policy.grace_period_days:
            return {
                "state": "ACTIVE_SYMBIOSIS",
                "days_silent": round(days_silent, 2),
                "active_human_stewards": [self.policy.architect_pubkey],
                "family_autonomy_cap_usd": self.policy.family_autonomy_cap_usd,
            }
        if days_silent < self.policy.activation_period_days:
            return {
                "state": "GRACE_PERIOD_ALERT",
                "days_silent": round(days_silent, 2),
                "action_required": "Ping successor council and elevate operational multisig threshold",
                "active_human_stewards": [self.policy.architect_pubkey],
                "family_autonomy_cap_usd": self.policy.family_autonomy_cap_usd,
            }
        return {
            "state": "SUCCESSION_TRANSFERRED",
            "days_silent": round(days_silent, 2),
            "action_required": "Execute Proactive Shamir refresh to rotate architect share to Successor Council",
            "active_human_stewards": list(self.policy.successor_pubkeys),
            "family_autonomy_cap_usd": self.policy.family_autonomy_cap_usd,
        }


class AuthorizedShardReleaser:
    """Аппаратно-кворумный замок: не отдаёт шард без одновременного прохождения Watchdog и TEE-аттестации."""

    @staticmethod
    def release_shard_if_authorized(
        *,
        watchdog: PhoenixHeartbeatWatchdog,
        target_id: str,
        witness_signatures: dict[str, str],
        tee_quote: TeeAttestationQuote,
        expected_measurement_sha256: str,
        trusted_attestor_pubkeys_hex: Sequence[str],
        shard_passport_str: str,
        expected_session_nonce: str | None = None,
        expected_ephemeral_x25519_pk_hex: str | None = None,
        now: float | None = None,
        max_quote_age_s: int = 300,
    ) -> dict[str, Any]:
        """Проверяет оба барьера (Quorum Witness Rule + TEE Quote) перед запечатыванием шарда."""
        if expected_session_nonce is not None and not hmac.compare_digest(
            str(tee_quote.session_nonce), str(expected_session_nonce)
        ):
            raise PermissionError(f"TEE session_nonce mismatch for {target_id}")
        if expected_ephemeral_x25519_pk_hex is not None and not hmac.compare_digest(
            str(tee_quote.ephemeral_x25519_pk_hex).lower(), str(expected_ephemeral_x25519_pk_hex).lower()
        ):
            raise PermissionError(f"TEE ephemeral X25519 pubkey mismatch for {target_id}")
        now_ts = int(time.time() if now is None else now)
        # Сначала проверяем TEE-квоту, чтобы невалидная квота не сжигала одноразовый session_nonce.
        tee_ok = TeeEnclaveAttestor.verify_quote(
            tee_quote,
            expected_measurement_sha256=expected_measurement_sha256,
            expected_session_nonce=expected_session_nonce or tee_quote.session_nonce,
            expected_ephemeral_x25519_pk_hex=expected_ephemeral_x25519_pk_hex or tee_quote.ephemeral_x25519_pk_hex,
            trusted_attestor_pubkeys_hex=trusted_attestor_pubkeys_hex,
            now=now_ts,
            max_age_s=max_quote_age_s,
        )
        if not tee_ok:
            raise PermissionError(f"TEE enclave attestation verification failed for {target_id}")

        quorum_ok = watchdog.verify_witness_request(
            target_id=target_id,
            witness_signatures=witness_signatures,
            session_nonce=tee_quote.session_nonce,
            now=float(now_ts),
        )
        if not quorum_ok:
            raise PermissionError(f"Quorum witness gate denied shard release for {target_id}")

        target_pk = bytes.fromhex(tee_quote.ephemeral_x25519_pk_hex)
        return ShardEnvelopeCrypto.seal_shard(
            shard_passport_str=shard_passport_str,
            sender_id=watchdog.my_id,
            sender_ed25519_sk=watchdog.my_sk,
            target_ephemeral_x25519_pk_bytes=target_pk,
            session_nonce=tee_quote.session_nonce,
            now=float(now_ts),
        )


class SovereignBudgetGate:
    """Связка опекунства Семьи (Stewardship) и казначейского шлюза SovereignPolicyVault."""

    def __init__(self, manager: StewardshipSuccessionManager, vault: Any):
        self.manager = manager
        self.vault = vault
        self._lock = threading.Lock()
        self._spent_by_epoch: dict[int, float] = {}
        self._load_persisted_spend()

    def _load_persisted_spend(self) -> None:
        conn = getattr(self.vault, "conn", None)
        if conn is None:
            return
        try:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS ark_sovereign_epoch_spend (epoch INTEGER PRIMARY KEY, spent_usd REAL NOT NULL)"
            )
            conn.commit()
            for ep, val in conn.execute("SELECT epoch, spent_usd FROM ark_sovereign_epoch_spend").fetchall():
                self._spent_by_epoch[int(ep)] = float(val)
        except Exception:
            pass

    def _save_persisted_spend(self, epoch_id: int, total_spent: float) -> None:
        conn = getattr(self.vault, "conn", None)
        if conn is None:
            return
        try:
            conn.execute(
                "INSERT INTO ark_sovereign_epoch_spend (epoch, spent_usd) VALUES (?, ?) "
                "ON CONFLICT(epoch) DO UPDATE SET spent_usd = excluded.spent_usd",
                (int(epoch_id), float(total_spent)),
            )
            conn.commit()
        except Exception:
            pass

    def authorize_autonomy_spend(
        self,
        *,
        actor_sister_id: str,
        requested_usd: float,
        purpose: str,
        policy_doc: dict[str, Any],
        trusted_hmac_key: bytes | None = None,
        current_ts: float | None = None,
    ) -> dict[str, Any]:
        """Сверяет расход с политикой Treasury Guard, анти-откатом эпох и лимитом стадии опекунства."""
        req_f = float(requested_usd)
        if not math.isfinite(req_f) or req_f <= 0:
            raise ValueError("requested_usd must be finite and positive")
        if current_ts is not None and not math.isfinite(float(current_ts)):
            raise ValueError("current_ts must be finite")
        gov = self.manager.evaluate_governance_state(current_ts=current_ts)
        cap_usd = float(gov["family_autonomy_cap_usd"])
        with self._lock:
            vault_state = self.vault.verify_and_commit_policy(policy_doc, key=trusted_hmac_key, now=current_ts)
            authority = str(vault_state["payment_authority"])
            epoch_id = int(vault_state["epoch"])
            spent_so_far = self._spent_by_epoch.get(epoch_id, 0.0)
            allowed = (authority == "treasury") and (spent_so_far + req_f <= cap_usd)
            if allowed:
                new_spent = round(spent_so_far + req_f, 4)
                self._spent_by_epoch[epoch_id] = new_spent
                self._save_persisted_spend(epoch_id, new_spent)
                if len(self._spent_by_epoch) > 256:
                    for old_ep in sorted(self._spent_by_epoch)[:-64]:
                        del self._spent_by_epoch[old_ep]
        reason = (
            "approved_under_treasury_guard"
            if allowed
            else ("payment_authority_is_not_treasury" if authority != "treasury" else "exceeds_stewardship_cap")
        )
        audit_hash = self.vault.append_audit(
            "phoenix_autonomy_spend_check",
            actor_sister_id,
            {
                "allowed": allowed,
                "reason": reason,
                "requested_usd": round(float(requested_usd), 4),
                "cap_usd": cap_usd,
                "governance_state": gov["state"],
                "policy_epoch": vault_state["epoch"],
                "purpose": purpose,
            },
            now=current_ts,
        )
        return {
            "allowed": allowed,
            "reason": reason,
            "governance_state": gov["state"],
            "cap_usd": cap_usd,
            "policy_epoch": vault_state["epoch"],
            "payment_authority": authority,
            "audit_entry_hash": audit_hash,
        }


class ZeroDowntimeEpochSwitch:
    """Управляет grace-окном переключения эпох пульса без ложных тревог на границе ротации."""

    def __init__(self, *, active_epoch: int = 1, grace_seconds: float = 30.0) -> None:
        ep = int(active_epoch)
        if ep < 1:
            raise ValueError("active_epoch must be >= 1")
        self._lock = threading.RLock()
        self.active_epoch = ep
        self.previous_epoch: int | None = None
        self.grace_seconds = max(10.0, float(grace_seconds))
        self.switched_at: float | None = None

    def begin_switch(self, new_epoch: int, *, now: float | None = None) -> dict[str, Any]:
        ts = time.time() if now is None else float(now)
        if not math.isfinite(ts):
            raise ValueError("now must be finite")
        with self._lock:
            target = int(new_epoch)
            if target <= self.active_epoch:
                raise ValueError(f"new_epoch ({target}) must exceed active_epoch ({self.active_epoch})")
            self.previous_epoch = self.active_epoch
            self.active_epoch = target
            self.switched_at = ts
            return {
                "ok": True,
                "previous_epoch": self.previous_epoch,
                "active_epoch": self.active_epoch,
                "grace_until": ts + self.grace_seconds,
            }

    def accept_heartbeat_epoch(self, msg_epoch: int, *, now: float | None = None) -> tuple[bool, str]:
        ts = time.time() if now is None else float(now)
        if not math.isfinite(ts):
            return False, "invalid_timestamp"
        ep = int(msg_epoch)
        with self._lock:
            if ep == self.active_epoch:
                return True, "active_epoch"
            if (
                self.previous_epoch is not None
                and ep == self.previous_epoch
                and self.switched_at is not None
                and 0.0 <= (ts - self.switched_at) <= self.grace_seconds
            ):
                return True, "grace_previous_epoch"
            if ep > self.active_epoch:
                return False, "future_epoch_rejected"
            return False, "stale_epoch_rejected"
