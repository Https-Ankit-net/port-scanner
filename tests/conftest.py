import socket
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


@pytest.fixture
def listener():
    """Start a tiny TCP server on a free 127.0.0.1 port that sends `greeting`."""
    servers = []

    def _start(greeting=b""):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        port = srv.getsockname()[1]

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
        return port

    yield _start
    for s in servers:
        s.close()


@pytest.fixture
def closed_port():
    """A port that nothing listens on: bind to get a free one, then let it go."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port
