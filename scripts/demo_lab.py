#!/usr/bin/env python3
"""Fake "risky" services for the demo, on 127.0.0.1 only. Press Ctrl+C to stop.

They don't do anything real: each one accepts a connection, says hello like
the real service would (or stays silent, like RDP), and hangs up. That gives
the scanner something realistic to find without installing Telnet or Redis.
"""
import socket
import socketserver
import threading

FAKE = {
    2222: b"SSH-2.0-OpenSSH_9.6 LabVM\r\n",
    2323: b"\r\nlabvm login: ",                       # Telnet prompt
    3389: b"",                                         # RDP waits for the client
    5900: b"RFB 003.008\n",                            # VNC protocol greeting
    6379: b"",                                         # Redis waits for a command
    8080: None,                                        # answers HTTP requests
    27017: b"",                                        # MongoDB waits for the client
}


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        greeting = FAKE[self.server.server_address[1]]
        if greeting is None:  # tiny web server
            self.request.settimeout(2)
            try:
                self.request.recv(1024)
            except OSError:
                pass
            self.request.sendall(b"HTTP/1.0 200 OK\r\nServer: LabHTTP/1.0\r\nContent-Length: 0\r\n\r\n")
        elif greeting:
            self.request.sendall(greeting)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    servers = []
    for port in FAKE:
        try:
            srv = Server(("127.0.0.1", port), Handler)  # 127.0.0.1: never reachable from the network
        except OSError as err:
            print(f"skip {port}: {err}")
            continue
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        print(f"fake service listening on 127.0.0.1:{port}")
    print("Now run:  python -m portscan 127.0.0.1   (Ctrl+C here to stop)")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        for srv in servers:
            srv.shutdown()


if __name__ == "__main__":
    main()
