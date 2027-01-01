# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Запросы программы к самой себе: Studio и общий процесс MCP на этом компьютере.

urllib берёт прокси из HTTP_PROXY и настроек системы и отправил бы туда же запрос к 127.0.0.1 вместе с ключом доступа.
На рабочем месте с прокси ключ памяти уходил бы на чужой компьютер, а связь не работала.
"""
from __future__ import annotations

import urllib.request


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kw):
        return None         # перенаправление унесло бы ключ на другой адрес


_DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def urlopen(request: urllib.request.Request | str, timeout: float = 10.0):
    """Как urllib.request.urlopen, но всегда напрямую: без прокси и перенаправлений."""
    return _DIRECT.open(request, timeout=timeout)
