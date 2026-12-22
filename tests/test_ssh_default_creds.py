"""The scanner's default-password check against a real (loopback) SSH server."""
import pytest

pytest.importorskip("paramiko")

from scanner import default_creds                      # noqa: E402
from tests.ssh_server import FakeTarget                 # noqa: E402

LOCAL = "127.0.0.1"


# ---- default-credential check over real SSH ----------------------------------
def test_ssh_default_password_is_found():
    t = FakeTarget(passwords={"msfadmin": "msfadmin"})
    try:
        f = default_creds._check_ssh(LOCAL, t.port)
    finally:
        t.close()
    assert f and (f.service, f.username, f.password) == ("ssh", "msfadmin", "msfadmin")


def test_ssh_strong_password_is_not_flagged():
    t = FakeTarget(passwords={"admin": "Tr0ub4dor&3-very-long"})
    try:
        assert default_creds._check_ssh(LOCAL, t.port) is None
        tried = {u for u, _ in t.logins}
    finally:
        t.close()
    assert tried == {u for u, _ in default_creds.DEFAULT_CREDS}        # one try each, no more
    assert len(t.logins) == len(default_creds.DEFAULT_CREDS)


def test_ssh_check_on_dead_port_is_quiet():
    import socket
    s = socket.socket(); s.bind((LOCAL, 0)); port = s.getsockname()[1]; s.close()
    assert default_creds._check_ssh(LOCAL, port) is None

