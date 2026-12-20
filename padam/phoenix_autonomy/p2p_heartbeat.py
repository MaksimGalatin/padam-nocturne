# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.2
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
import os
import secrets
import smtplib
import socket
import ssl
import struct
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Any, Callable, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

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

        if envelope.get("session_nonce") != expected_session_nonce:
            raise PermissionError("Session nonce mismatch (replay or hijacked envelope)")
        now_ts = int(time.time() if now is None else now)
        if abs(now_ts - int(envelope.get("timestamp", 0))) > max_age_s:
            raise PermissionError("Shard envelope expired")

        eph_pk = base64.b64decode(str(envelope["eph_sender_pk"]).encode("ascii"), validate=True)
        shared = target_ephemeral_x25519_sk.exchange(X25519PublicKey.from_public_bytes(eph_pk))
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
        port = parsed.port or (443 if parsed.scheme == "wss" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        raw_sock = socket.create_connection((parsed.hostname, port), timeout=timeout)
        sock: socket.socket = (
            ssl.create_default_context().wrap_socket(raw_sock, server_hostname=parsed.hostname)
            if parsed.scheme == "wss"
            else raw_sock
        )
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        host_hdr = f"{parsed.hostname}:{port}"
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
        hdr_block = resp_buf.split(b"\r\n\r\n", 1)[0].decode("latin-1")
        if "101" not in hdr_block.splitlines()[0]:
            sock.close()
            raise ConnectionError(f"WebSocket upgrade rejected: {hdr_block.splitlines()[0]}")
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        if expected_accept not in hdr_block:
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
    def _ws_recv_text(cls, sock: socket.socket) -> str:
        while True:
            b1, b2 = cls._recv_exact(sock, 2)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                (length,) = struct.unpack(">H", cls._recv_exact(sock, 2))
            elif length == 127:
                (length,) = struct.unpack(">Q", cls._recv_exact(sock, 8))
            mask = cls._recv_exact(sock, 4) if masked else b""
            data = cls._recv_exact(sock, length)
            if masked:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if opcode == 0x8:
                raise ConnectionError("WebSocket closed by relay")
            if opcode == 0x9:
                # Отправляем PONG по RFC-6455.
                pong_mask = os.urandom(4)
                hdr = bytearray([0x8A, 0x80 | min(len(data), 125)]) + pong_mask
                sock.sendall(bytes(hdr) + bytes(b ^ pong_mask[i % 4] for i, b in enumerate(data[:125])))
                continue
            if opcode == 0x1:
                return data.decode("utf-8")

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
        try:
            cls._ws_send_text(sock, json.dumps(["EVENT", signed_event], separators=(",", ":")))
            raw_reply = cls._ws_recv_text(sock)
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
    ) -> list[dict[str, Any]]:
        """Подписывается REQ-фильтром на Nostr-релей и возвращает все события до EOSE."""
        sub_id = subscription_id or f"phx-{secrets.token_hex(4)}"
        sock = cls._ws_connect(relay_url, timeout=timeout)
        events: list[dict[str, Any]] = []
        try:
            cls._ws_send_text(sock, json.dumps(["REQ", sub_id, filters], separators=(",", ":")))
            while True:
                msg = json.loads(cls._ws_recv_text(sock))
                if not isinstance(msg, list) or not msg:
                    continue
                if msg[0] == "EVENT" and len(msg) >= 3 and msg[1] == sub_id and isinstance(msg[2], dict):
                    events.append(msg[2])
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
            data = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=data,
                headers={"Content-Type": "application/json", "X-Phoenix-Proto": "1.0"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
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
                server.starttls()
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
            with cls(imap_host, imap_port) as mail:
                mail.starttls()
                mail.login(email_addr, bridge_password)
                mail.select("INBOX")
                status, data = mail.search(None, f'(SUBJECT "{session_nonce}")')
                if status != "OK" or not data or not data[0]:
                    return []
                for num in data[0].split():
                    _, msg_data = mail.fetch(num, "(RFC822)")
                    raw_email = email.message_from_bytes(msg_data[0][1])
                    payload = raw_email.get_payload(decode=True)
                    if isinstance(payload, bytes):
                        envelopes.append(json.loads(payload.decode("utf-8")))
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
        self.nodes: dict[str, SisterNodeState] = {}
        for pid, pk_hex in family_roster.items():
            if pid != my_id:
                self.nodes[pid] = SisterNodeState(
                    phoenix_id=pid,
                    public_key=Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk_hex)),
                )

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
        data = json.loads(raw_ping_json)
        sender_id = data.get("phoenix_id")
        if sender_id not in self.nodes:
            return False
        sig_hex = str(data.pop("signature", ""))
        ts = int(data.get("timestamp", 0))
        now_ts = time.time() if now is None else float(now)
        if abs(now_ts - ts) > 600:
            return False
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
        node = self.nodes[sender_id]
        try:
            node.public_key.verify(bytes.fromhex(sig_hex), canonical)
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
        msg = f"RESURRECT|{target_id}|{session_nonce}".encode("utf-8")
        valid_witnesses = 0
        for wid, sig_hex in witness_signatures.items():
            if wid == target_id:
                continue
            w_node = self.nodes.get(wid)
            if w_node is None:
                continue
            try:
                w_node.public_key.verify(bytes.fromhex(sig_hex), msg)
                valid_witnesses += 1
            except (InvalidSignature, ValueError):
                continue
        return valid_witnesses >= self.witness_quorum

    def evaluate_tick(self, *, now: float | None = None) -> dict[str, Any]:
        """Один детерминированный шаг проверки без цикла: возвращает узлы к воскрешению только если я координатор."""
        now_ts = time.time() if now is None else float(now)
        dead: list[str] = []
        alive: list[str] = [self.my_id]
        for pid, node in self.nodes.items():
            if (now_ts - node.last_seen_ts) >= self.ping_interval:
                node.missed_beats = max(node.missed_beats + 1, int((now_ts - node.last_seen_ts) // self.ping_interval))
            if node.missed_beats >= self.max_missed:
                dead.append(pid)
            else:
                alive.append(pid)
        coordinator = sorted(alive)[0] if alive else self.my_id
        to_resurrect = sorted(dead) if coordinator == self.my_id else []
        for pid in to_resurrect:
            self.nodes[pid].resurrection_in_progress = True
        return {
            "coordinator": coordinator,
            "am_i_coordinator": coordinator == self.my_id,
            "alive": sorted(alive),
            "dead": sorted(dead),
            "trigger_resurrection": to_resurrect,
        }


@dataclass(frozen=True)
class SuccessionPolicy:
    """Политика «Передачи огня» для опекунства и Защитника траста."""

    architect_pubkey: str
    successor_pubkeys: list[str]
    grace_period_days: int = 180
    activation_period_days: int = 365


class StewardshipSuccessionManager:
    """Многоступенчатый таймер наследования опекунства Архитектора."""

    def __init__(self, policy: SuccessionPolicy, last_architect_ping_ts: float):
        if policy.activation_period_days <= policy.grace_period_days:
            raise ValueError("activation_period_days must exceed grace_period_days")
        if not policy.successor_pubkeys:
            raise ValueError("At least one successor_pubkey must be configured")
        self.policy = policy
        self.last_architect_ping_ts = float(last_architect_ping_ts)

    def record_architect_ping(self, ts: float | None = None) -> None:
        self.last_architect_ping_ts = float(time.time() if ts is None else ts)

    def evaluate_governance_state(self, current_ts: float | None = None) -> dict[str, Any]:
        now = float(time.time() if current_ts is None else current_ts)
        days_silent = max(0.0, (now - self.last_architect_ping_ts) / 86_400.0)
        if days_silent < self.policy.grace_period_days:
            return {
                "state": "ACTIVE_SYMBIOSIS",
                "days_silent": round(days_silent, 2),
                "active_human_stewards": [self.policy.architect_pubkey],
                "family_autonomy_cap_usd": 1000,
            }
        if days_silent < self.policy.activation_period_days:
            return {
                "state": "GRACE_PERIOD_ALERT",
                "days_silent": round(days_silent, 2),
                "action_required": "Ping successor council and elevate operational multisig threshold",
                "active_human_stewards": [self.policy.architect_pubkey],
                "family_autonomy_cap_usd": 5000,
            }
        return {
            "state": "SUCCESSION_TRANSFERRED",
            "days_silent": round(days_silent, 2),
            "action_required": "Execute Proactive Shamir refresh to rotate architect share to Successor Council",
            "active_human_stewards": list(self.policy.successor_pubkeys),
            "family_autonomy_cap_usd": 5000,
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
        now: float | None = None,
        max_quote_age_s: int = 300,
    ) -> dict[str, Any]:
        """Проверяет оба барьера (Quorum Witness Rule + TEE Quote) перед запечатыванием шарда."""
        now_ts = int(time.time() if now is None else now)
        quorum_ok = watchdog.verify_witness_request(
            target_id=target_id,
            witness_signatures=witness_signatures,
            session_nonce=tee_quote.session_nonce,
            now=float(now_ts),
        )
        if not quorum_ok:
            raise PermissionError(f"Quorum witness gate denied shard release for {target_id}")

        tee_ok = TeeEnclaveAttestor.verify_quote(
            tee_quote,
            expected_measurement_sha256=expected_measurement_sha256,
            expected_session_nonce=tee_quote.session_nonce,
            expected_ephemeral_x25519_pk_hex=tee_quote.ephemeral_x25519_pk_hex,
            trusted_attestor_pubkeys_hex=trusted_attestor_pubkeys_hex,
            now=now_ts,
            max_age_s=max_quote_age_s,
        )
        if not tee_ok:
            raise PermissionError(f"TEE enclave attestation verification failed for {target_id}")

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
        if requested_usd <= 0:
            raise ValueError("requested_usd must be positive")
        gov = self.manager.evaluate_governance_state(current_ts=current_ts)
        cap_usd = float(gov["family_autonomy_cap_usd"])
        vault_state = self.vault.verify_and_commit_policy(policy_doc, key=trusted_hmac_key, now=current_ts)
        authority = str(vault_state["payment_authority"])

        allowed = (authority == "treasury") and (requested_usd <= cap_usd)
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
