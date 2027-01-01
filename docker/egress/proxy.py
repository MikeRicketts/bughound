#!/usr/bin/env python3
"""Allowlisted CONNECT proxy; no API keys or HTTP payload inspection."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
from pathlib import Path
import select
import socket
import sys

# Must be longer than hunter/llm.py waits: thinking models can be silent for minutes,
# and dropping the connection means paying for an answer that never arrives.
IDLE_SECONDS = 900

# The names to allow can also be arguments. docker/simple.yaml uses that for a second one, for downloads.
ALLOWLIST = frozenset(sys.argv[1:]) or frozenset(
    line.strip().lower()
    for line in Path("/opt/bughunter/allowlist.txt").read_text().splitlines()
    if line.strip() and not line.startswith("#")
)


class Proxy(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class Handler(BaseHTTPRequestHandler):
    def refuse(self, reason="forbidden"):
        self.send_error(403, reason)

    def do_GET(self):
        self.refuse("CONNECT required")

    def do_POST(self):
        self.refuse("CONNECT required")

    def do_CONNECT(self):
        try:
            host, port_text = self.path.rsplit(":", 1)
            port = int(port_text)
        except (ValueError, TypeError):
            self.refuse("invalid authority")
            return
        host = host.lower()
        if port != 443 or host not in ALLOWLIST:
            self.refuse("host/port not allowlisted")
            return
        try:
            ipaddress.ip_address(host)
            self.refuse("raw IP addresses forbidden")
            return
        except ValueError:
            pass
        try:
            resolved = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
        except socket.gaierror:
            self.refuse("DNS resolution forbidden/failed")
            return
        addresses = []
        for family, socktype, protocol, canonical, sockaddr in resolved:
            address = ipaddress.ip_address(sockaddr[0])
            if not address.is_global:
                self.refuse("resolved address is private/local/non-global")
                return
            addresses.append((family, socktype, protocol, sockaddr))
        if not addresses:
            self.refuse("no resolved address")
            return

        for family, socktype, protocol, sockaddr in addresses:
            upstream = socket.socket(family, socktype, protocol)
            try:
                upstream.settimeout(5)
                upstream.connect(sockaddr)
                upstream.settimeout(None)
                break
            except OSError:
                upstream.close()
        else:
            self.send_error(502, "upstream connection failed")
            return

        try:
            self.connection.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            sockets = [self.connection, upstream]
            while True:
                readable, _, exceptional = select.select(sockets, [], sockets, IDLE_SECONDS)
                if exceptional or not readable:
                    break
                for source in readable:
                    destination = upstream if source is self.connection else self.connection
                    data = source.recv(65536)
                    if not data:
                        return
                    destination.sendall(data)
        except (ConnectionError, OSError):
            return
        finally:
            upstream.close()

    def log_message(self, format_string, *args):
        print(format_string % args, flush=True)


Proxy(("0.0.0.0", 8080), Handler).serve_forever()
