# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""HTTP-сервер PADAM без обратного поиска имени в DNS при запуске.

16.11.2026. Стандартный `http.server.HTTPServer.server_bind` вызывает `socket.getfqdn(host)` —
обратный поиск имени компьютера в DNS. На macOS он висит десятки секунд (замер в CI GitHub на всех
четырёх версиях Python: процесс жив, но за 30 с так и не начал слушать; трассировка faulthandler
указала на `socket.getfqdn`). Из-за этого на Маке медленно стартовали `padam api`, PADAM Studio,
MCP по HTTP и общий демон `--auto-daemon`.

Имя сервера PADAM нигде не использует: обработчики не читают `server_name`, а слушаем мы на
адресе, который нам дали. Поэтому имя — это просто сам адрес, без похода в DNS.
"""
from __future__ import annotations

import socket
import socketserver
import sys
import threading
from http.server import ThreadingHTTPServer as _StdThreadingHTTPServer


_замок = threading.Lock()


class ThreadingHTTPServer(_StdThreadingHTTPServer):
    """Тот же `ThreadingHTTPServer`, но `server_bind` не обращается к DNS, а число одновременных соединений ограничено:
    24.12.2026 — 300 начатых и брошенных запросов держали 300 потоков. Срок на приём задаёт `timeout` обработчика."""

    MAX_CONNECTIONS = 256
    # На Windows «повторное использование адреса» позволяет двум программам слушать один порт: вторая Студия печатала
    # ссылку, а отвечала первая (24.12.2026).
    allow_reuse_address = sys.platform != "win32"

    def process_request(self, request, client_address):
        with _замок:
            живых = getattr(self, "_живых", 0)
            if живых < self.MAX_CONNECTIONS:
                self._живых = живых + 1
        if живых >= self.MAX_CONNECTIONS:
            return self.shutdown_request(request)
        return super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            with _замок:
                self._живых -= 1

    def handle_error(self, request, client_address) -> None:
        """Вкладка закрыта или связь пропала посреди ответа: это не ошибка программы, трассу в журнал не пишем."""
        if isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            return
        super().handle_error(request, client_address)

    def server_bind(self) -> None:
        if sys.platform == "win32":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)
