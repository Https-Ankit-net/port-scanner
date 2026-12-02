import socket
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))


@pytest.fixture
def listener():
    """Start a tiny TCP server on a free 127.0.0.1 port (a NON-standard port)
    that sends `greeting`, or answers HTTP when greeting is None."""
    servers = []

    def _start(greeting=b""):
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen()

        def serve():
            while True:
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                with conn:
                    if greeting:
                        conn.sendall(greeting)
        threading.Thread(target=serve, daemon=True).start()
        servers.append(srv)
        return srv.getsockname()[1]

    yield _start
    for s in servers:
        s.close()


@pytest.fixture
def closed_port():
    """A port nothing listens on: bind to get a free one, then let it go."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port
