#!/usr/bin/env python3
"""Harmless fake services on 127.0.0.1 for the SafeScan demo. Ctrl+C stops them.

Each one accepts a connection, says what the real service would say, and hangs
up. Nothing is installed, nothing is exposed to the network (127.0.0.1 only),
and every port is a non-standard one, so SafeScan has to recognise them from
their banners, not their port numbers.

    python scripts/demo_lab.py            # then, in another terminal:
    python -m safescan 127.0.0.1 --ports 2000-9000
"""
import socketserver
import threading

LAB = {
    2121: ("FTP", b"220 Demo FTP ready\r\n"),
    2222: ("SSH", b"SSH-2.0-OpenSSH_9.6 DemoLab\r\n"),
    2323: ("Telnet", b"\r\nDemo lab router\r\nlogin: "),
    6380: ("Redis", b"-NOAUTH Authentication required.\r\n"),
    8081: ("HTTP", None),  # waits for a request, like a real web server
}


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        _, greeting = LAB[self.server.server_address[1]]
        if greeting is not None:
            self.request.sendall(greeting)
            return
        self.request.settimeout(2)
        try:
            self.request.recv(1024)
        except OSError:
            return
        self.request.sendall(b"HTTP/1.0 200 OK\r\nServer: DemoHTTP/1.0\r\nContent-Length: 0\r\n\r\n")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def start(host="127.0.0.1"):
    servers = []
    for port, (name, _) in LAB.items():
        srv = Server((host, port), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        print(f"fake {name:<7} on {host}:{port}")
    return servers


if __name__ == "__main__":
    running = start()
    print("Demo lab running. Press Ctrl+C to stop it.")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        for srv in running:
            srv.shutdown()
        print("\nDemo lab stopped.")
