"""The hosted server's TLS listener: a real process, real sockets."""

from __future__ import annotations

import os
import signal
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

import pytest

RUN = """
import admrl_mcp.hosted as hosted
hosted.CERTIFICATE_RELOAD_SECONDS = 0.2
hosted.main()
"""


def issue(directory: Path, name: str) -> None:
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2"]
        + ["-subj", f"/CN={name}", "-addext", "subjectAltName=DNS:mcp.test"]
        + ["-keyout", str(directory / "new.key"), "-out", str(directory / "new.crt")],
        check=True,
        capture_output=True,
    )
    os.replace(directory / "new.key", directory / "tls.key")
    os.replace(directory / "new.crt", directory / "tls.crt")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def ask(port: int, tls: ssl.SSLContext | None = None) -> tuple[bytes, bytes]:
    """The first line of GET /healthz, and the certificate the server showed."""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        conn = tls.wrap_socket(raw, server_hostname="mcp.test") if tls else raw
        with conn:
            shown = conn.getpeercert(binary_form=True) if isinstance(conn, ssl.SSLSocket) else b""
            conn.sendall(b"GET /healthz HTTP/1.1\r\nHost: mcp.test\r\nConnection: close\r\n\r\n")
            return conn.recv(100).split(b"\r\n")[0], shown or b""


def trusting(directory: Path) -> ssl.SSLContext:
    return ssl.create_default_context(cafile=str(directory / "tls.crt"))


def eventually(call):  # type: ignore[no-untyped-def]
    deadline = time.monotonic() + 20
    while True:
        try:
            return call()
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.1)


@pytest.mark.parametrize("only", [False, True])
def test_serves_tls_and_stops(tmp_path: Path, only: bool) -> None:
    issue(tmp_path, "first")
    plain, secure = free_port(), free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("ADMRL_")} | {
        "ADMRL_MCP_HOST": "127.0.0.1",
        "ADMRL_MCP_PORT": str(plain),
        "TLS_PORT": str(secure),
        "TLS_CERT_FILE": str(tmp_path / "tls.crt"),
        "TLS_KEY_FILE": str(tmp_path / "tls.key"),
        "TLS_ONLY": str(only).lower(),
    }
    process = subprocess.Popen([sys.executable, "-c", RUN], env=env, stderr=subprocess.PIPE)
    try:
        status, first = eventually(lambda: ask(secure, trusting(tmp_path)))
        assert status == b"HTTP/1.1 200 OK"
        if only:
            with pytest.raises(OSError):
                ask(plain)
        else:
            assert ask(plain)[0] == b"HTTP/1.1 200 OK"

        old = trusting(tmp_path)
        old.maximum_version = ssl.TLSVersion.TLSv1_2
        with pytest.raises(OSError):
            ask(secure, old)

        (tmp_path / "tls.key").write_text("half a renewal")
        time.sleep(0.6)
        assert ask(secure, trusting(tmp_path))[1] == first
        issue(tmp_path, "second")
        assert eventually(lambda: ask(secure, trusting(tmp_path)))[1] != first

        process.send_signal(signal.SIGTERM)
        process.wait(timeout=15)
        for port in (plain, secure):
            with pytest.raises(OSError):
                ask(port)
    finally:
        process.kill()
        process.communicate()


@pytest.mark.parametrize("env", [{"TLS_CERT_FILE": "c"}, {"TLS_KEY_FILE": "k"}, {"TLS_ONLY": "true"}])
def test_incomplete_settings_do_not_start(env: dict[str, str]) -> None:
    clean = {k: v for k, v in os.environ.items() if not k.startswith("ADMRL_")}
    done = subprocess.run([sys.executable, "-c", RUN], env=clean | env, capture_output=True, timeout=30)
    assert done.returncode != 0
    assert b"go together" in done.stderr
