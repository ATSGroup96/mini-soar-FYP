"""
A tiny real SSH server for tests (paramiko, loopback only).

It lets the scanner's default-password check (scanner/default_creds.py) run
against a real SSH login without any VM. It accepts a password login only when
the user and password match the ones it was given, and records every try.
"""
from __future__ import annotations

import socket
import threading

import paramiko


class FakeTarget:
    def __init__(self, passwords: dict | None = None):
        self.passwords = passwords or {}
        self.logins: list[tuple[str, str]] = []
        self._host_key = paramiko.RSAKey.generate(2048)
        self._sock = socket.socket()
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(20)
        self.port = self._sock.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._loop, daemon=True).start()

    def close(self):
        self._stop = True
        self._sock.close()

    def _loop(self):
        while not self._stop:
            try:
                client, _ = self._sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(client,), daemon=True).start()

    def _serve(self, client):
        target = self

        class Server(paramiko.ServerInterface):
            def get_allowed_auths(self, username):
                return "password"

            def check_auth_password(self, username, password):
                target.logins.append((username, password))
                ok = target.passwords.get(username) == password
                return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

            def check_channel_request(self, kind, chanid):
                return paramiko.OPEN_SUCCEEDED if kind == "session" \
                    else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

        try:
            t = paramiko.Transport(client)
            t.add_server_key(self._host_key)
            t.start_server(server=Server())
            while t.is_active() and not self._stop:
                chan = t.accept(0.5)
                if chan is None and not t.is_active():
                    break
        except Exception:
            pass
        finally:
            try:
                client.close()
            except Exception:
                pass
