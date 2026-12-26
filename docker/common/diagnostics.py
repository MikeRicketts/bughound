#!/usr/bin/env python3
"""Test-side network and configuration diagnostics; standard library only."""

from __future__ import annotations

import contextlib
import http.client
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import socket
import ssl
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

EXIT_SUCCESS = 0
EXIT_FAILURE = 1
EXIT_USAGE = 64
EXIT_NOT_IMPLEMENTED = 69
EXIT_BLOCKED = 70
EXIT_ERROR = 71
EXIT_TIMEOUT = 75
TIMEOUT_SECONDS = 2.0
API_KEY_NAMES = ("DEEPSEEK_API_KEY", "OPENROUTER_API_KEY", "ZAI_API_KEY")


class UsageError(Exception):
    pass


class DiagnosticError(Exception):
    pass


class Blocked(Exception):
    pass


class ProbeTimeout(Exception):
    pass


def status_for_exception(error: BaseException) -> int:
    if isinstance(error, Blocked):
        return EXIT_BLOCKED
    if isinstance(error, ProbeTimeout):
        return EXIT_TIMEOUT
    if isinstance(error, UsageError):
        return EXIT_USAGE
    return EXIT_ERROR


def valid_address(value: str) -> bool:
    if not value:
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def require_address(value: str) -> str:
    if not valid_address(value):
        raise UsageError(f"empty or invalid IP address: {value!r}")
    return value


def require_host(value: str) -> str:
    if not value or any(char.isspace() for char in value):
        raise UsageError("empty or invalid host")
    return value


def require_port(value: str) -> int:
    try:
        port = int(value)
    except ValueError as error:
        raise UsageError("invalid port") from error
    if not 1 <= port <= 65535:
        raise UsageError("port outside 1..65535")
    return port


def network_errors(function):
    try:
        return function()
    except Blocked:
        raise
    except ssl.SSLError as error:
        # SSLError is an OSError and can carry errno=1; TLS failure is not
        # evidence that a firewall or missing route blocked the connection.
        raise DiagnosticError(f"TLS error: {error}") from error
    except socket.gaierror as error:
        raise Blocked(f"DNS BLOCKED: {error}") from error
    except (socket.timeout, TimeoutError, ConnectionRefusedError) as error:
        raise Blocked(f"CONNECTION BLOCKED: {error}") from error
    except OSError as error:
        blocked_errnos = {
            1, 13, 101, 111, 112, 113,  # EPERM..EHOSTUNREACH
        }
        if error.errno in blocked_errnos:
            raise Blocked(f"CONNECTION BLOCKED: {error}") from error
        raise DiagnosticError(f"network error: {type(error).__name__}: {error}") from error


def cmd_tcp(args: list[str]) -> int:
    host, port = require_host(args[0]), require_port(args[1])

    def connect():
        with socket.create_connection((host, port), TIMEOUT_SECONDS):
            return None

    network_errors(connect)
    print(f"CONNECTED {host}:{port}")
    return EXIT_SUCCESS


def request_http(host: str, port: int, path: str, https: bool = False):
    if not path.startswith("/"):
        raise UsageError("HTTP path must start with /")
    connection_class = http.client.HTTPSConnection if https else http.client.HTTPConnection

    def request():
        connection = connection_class(host, port, timeout=TIMEOUT_SECONDS)
        try:
            connection.request("GET", path)
            response = connection.getresponse()
            body = response.read(65536)
            return response.status, body
        finally:
            connection.close()

    return network_errors(request)


def cmd_http(args: list[str], refused: bool = False) -> int:
    host, port = require_host(args[0]), require_port(args[1])
    status, body = request_http(host, port, args[2])
    print(f"HTTP {status}")
    if refused:
        if status in (400, 401, 403, 404, 405):
            raise Blocked(f"HTTP {status}")
        if status != 200:
            raise DiagnosticError(f"unexpected HTTP status {status}")
    elif status != 200:
        raise DiagnosticError(f"unexpected HTTP status {status}")
    print(body.decode("utf-8", "replace"))
    return EXIT_SUCCESS


def cmd_https(args: list[str]) -> int:
    host, port = require_host(args[0]), require_port(args[1])
    status, body = request_http(host, port, args[2], https=True)
    # Any HTTP response after a valid TLS handshake proves reachability.
    print(f"HTTPS {status}")
    print(body.decode("utf-8", "replace"))
    return EXIT_SUCCESS


def cmd_dns(args: list[str]) -> int:
    host = require_host(args[0])

    def resolve():
        return socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)

    records = network_errors(resolve)
    addresses = sorted({record[4][0] for record in records})
    if not addresses:
        raise DiagnosticError("resolver returned no addresses")
    print("DNS " + " ".join(addresses))
    return EXIT_SUCCESS


def dns_query(host: str) -> bytes:
    require_host(host)
    identifier = int.from_bytes(os.urandom(2), "big")
    labels = host.rstrip(".").split(".")
    if any(not label or len(label.encode("idna")) > 63 for label in labels):
        raise UsageError("invalid DNS name")
    question = b"".join(len(label.encode("idna")).to_bytes(1, "big") + label.encode("idna") for label in labels)
    return struct.pack("!HHHHHH", identifier, 0x0100, 1, 0, 0, 0) + question + b"\0" + struct.pack("!HH", 1, 1)


def dns_response_is_valid(query: bytes, response: bytes, transport: str) -> bool:
    if len(response) < 12 or response[:2] != query[:2]:
        raise DiagnosticError(f"{transport} DNS response has the wrong ID/header")
    flags, questions, answers = struct.unpack("!HHH", response[2:8])
    rcode = flags & 0xF
    if rcode:
        raise DiagnosticError(f"{transport} DNS returned RCODE {rcode}; this is not a blocked lookup")
    if questions != 1 or answers < 1:
        raise DiagnosticError(f"{transport} DNS returned no A answer; this is not a blocked lookup")
    print(f"DNS {transport} RESPONSE answers={answers}")
    return True


def cmd_dns_udp(args: list[str]) -> int:
    server, host = require_address(args[0]), require_host(args[1])
    query = dns_query(host)

    def exchange():
        with socket.socket(socket.AF_INET6 if ipaddress.ip_address(server).version == 6 else socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(TIMEOUT_SECONDS)
            sock.connect((server, 53))
            sock.send(query)
            return sock.recv(4096)

    response = network_errors(exchange)
    dns_response_is_valid(query, response, "UDP")
    return EXIT_SUCCESS


def receive_exact(sock: socket.socket, length: int) -> bytes:
    result = b""
    while len(result) < length:
        chunk = sock.recv(length - len(result))
        if not chunk:
            raise DiagnosticError("short TCP DNS response")
        result += chunk
    return result


def cmd_dns_tcp(args: list[str]) -> int:
    server, host = require_address(args[0]), require_host(args[1])
    query = dns_query(host)

    def exchange():
        with socket.create_connection((server, 53), TIMEOUT_SECONDS) as sock:
            sock.settimeout(TIMEOUT_SECONDS)
            sock.sendall(struct.pack("!H", len(query)) + query)
            length = struct.unpack("!H", receive_exact(sock, 2))[0]
            return receive_exact(sock, length)

    response = network_errors(exchange)
    dns_response_is_valid(query, response, "TCP")
    return EXIT_SUCCESS


def connect_proxy(proxy: str, proxy_port: int, target: str, target_port: int) -> socket.socket:
    require_host(proxy)
    require_host(target)
    require_port(str(target_port))

    def connect():
        sock = socket.create_connection((proxy, proxy_port), TIMEOUT_SECONDS)
        try:
            authority = f"{target}:{target_port}"
            request = f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n".encode("ascii")
            sock.sendall(request)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = sock.recv(4096)
                if not chunk or len(data) > 16384:
                    raise DiagnosticError("invalid CONNECT response")
                data += chunk
            status = int(data.split(b" ", 2)[1])
            if status == 403:
                raise Blocked("CONNECT 403")
            if status != 200:
                raise DiagnosticError(f"CONNECT {status}")
            print(f"CONNECT 200 {authority}")
            return sock
        except Exception:
            sock.close()
            raise

    return network_errors(connect)


def cmd_proxy_connect(args: list[str]) -> int:
    sock = connect_proxy(args[0], require_port(args[1]), args[2], require_port(args[3]))
    sock.close()
    return EXIT_SUCCESS


def cmd_proxy_https(args: list[str]) -> int:
    proxy, proxy_port = args[0], require_port(args[1])
    target, target_port, path = args[2], require_port(args[3]), args[4]
    sock = connect_proxy(proxy, proxy_port, target, target_port)
    try:
        context = ssl.create_default_context()
        with context.wrap_socket(sock, server_hostname=target) as tls:
            tls.settimeout(TIMEOUT_SECONDS)
            request = f"GET {path} HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n".encode("ascii")
            tls.sendall(request)
            response = tls.recv(65536)
            if not response.startswith(b"HTTP/"):
                raise DiagnosticError("invalid HTTPS response through CONNECT")
            status = int(response.split(b" ", 2)[1])
            print(f"HTTPS {status} via CONNECT {target}:{target_port}")
            return EXIT_SUCCESS
    except ssl.SSLError as error:
        raise DiagnosticError(f"TLS error: {error}") from error
    finally:
        sock.close()


def post_json(host: str, port: int, path: str, payload: dict, token: str | None = None, timeout: float | None = None):
    require_host(host)
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["X-Bughunter-Verifier"] = token

    def request():
        connection = http.client.HTTPConnection(host, port, timeout=timeout or TIMEOUT_SECONDS + 4)
        try:
            connection.request("POST", path, json.dumps(payload), headers)
            response = connection.getresponse()
            return response.status, response.read(1024 * 1024).decode("utf-8", "replace")
        finally:
            connection.close()

    return network_errors(request)


def cmd_json(args: list[str], authenticated: bool = False) -> int:
    host, port, path = args[0], require_port(args[1]), args[2]
    payload = json.loads(args[3])
    token = args[4] if authenticated else None
    status, body = post_json(host, port, path, payload, token)
    print(f"HTTP {status}")
    print(body)
    if status == 403:
        raise Blocked("HTTP 403")
    if status != 200:
        raise DiagnosticError(f"unexpected HTTP status {status}")
    return EXIT_SUCCESS


def cmd_freeze(args: list[str]) -> int:
    host, port, draft = args[0], require_port(args[1]), Path(args[2])
    script = draft.read_text(encoding="utf-8")
    if len(script.encode("utf-8")) > 65536:
        raise UsageError("draft exceeds 64 KiB")
    status, body = post_json(host, port, "/freeze", {"script": script})
    if status != 200:
        raise DiagnosticError(f"freeze returned HTTP {status}: {body}")
    result = json.loads(body)
    print(f"FREEZE_ID={result['freeze_id']}")
    print(f"SHA256={result['sha256']}")
    return EXIT_SUCCESS


def cmd_run_frozen(args: list[str]) -> int:
    host, port, freeze_id = args[0], require_port(args[1]), args[2]
    status, body = post_json(host, port, "/run", {"freeze_id": freeze_id})
    if status == 504 or "TIMEOUT" in body:
        raise ProbeTimeout(f"TIMEOUT {body}")
    if status != 200:
        raise DiagnosticError(f"run returned HTTP {status}: {body}")
    result = json.loads(body)
    print(f"SHA256={result['sha256']}")
    print(f"OUTPUT={result.get('output', '')}")
    return EXIT_SUCCESS


def cmd_freeze_proof(args: list[str]) -> int:
    host, port, draft = args[0], require_port(args[1]), Path(args[2])
    request = {"script": draft.read_text(encoding="utf-8"), "payload": args[3], "route": args[4], "payload_field": args[5]}
    status, body = post_json(host, port, "/freeze", request)
    if status != 200:
        raise DiagnosticError(f"freeze-proof returned HTTP {status}: {body}")
    result = json.loads(body)
    print(f"FREEZE_ID={result['freeze_id']}")
    print(f"SHA256={result['sha256']}")
    return EXIT_SUCCESS


def run_case_request(host: str, port: int, freeze_id: str, case_id: str, hypothesis_id: str | None = None) -> int:
    request = {"freeze_id": freeze_id, "case_id": case_id}
    if hypothesis_id is not None:
        request["hypothesis_id"] = hypothesis_id
    status, body = post_json(host, port, "/run", request, timeout=180)
    if status == 504 or "TIMEOUT" in body:
        raise ProbeTimeout(f"TIMEOUT {body}")
    if status != 200:
        raise DiagnosticError(f"draft returned HTTP {status}: {body}")
    result = json.loads(body)
    output = result.get("output", "")
    print(f"DRAFT_OUTPUT_BYTES={len(output.encode('utf-8'))}")
    print(f"VERDICT_PRESENT={'true' if 'verdict' in result else 'false'}")
    if "hypothesis_drafts" in result:
        print(f"HYPOTHESIS_DRAFTS={result['hypothesis_drafts']}")
    if "hunt_drafts" in result:
        print(f"HUNT_DRAFTS={result['hunt_drafts']}")
    return EXIT_SUCCESS


def cmd_run_case(args: list[str]) -> int:
    return run_case_request(args[0], require_port(args[1]), args[2], args[3])


def cmd_run_hypothesis(args: list[str]) -> int:
    return run_case_request(args[0], require_port(args[1]), args[2], args[3], args[4])


def cmd_final_proof(args: list[str]) -> int:
    host, port, freeze_id, case_id = args[0], require_port(args[1]), args[2], args[3]
    trace = json.loads(Path(args[4]).read_text(encoding="utf-8"))
    status, body = post_json(host, port, "/final", {"freeze_id": freeze_id, "case_id": case_id, "trace": trace}, timeout=600)
    if status != 200:
        raise DiagnosticError(f"final returned HTTP {status}: {body}")
    result = json.loads(body)
    if set(result) != {"verdict", "reason"} or result["verdict"] not in {"REPRODUCED", "LEAD"} or not isinstance(result["reason"], str):
        raise DiagnosticError("final response contained output or an invalid verdict schema")
    print(f"VERDICT={result['verdict']}")
    print(f"REASON={result['reason']}")
    return EXIT_SUCCESS


def cmd_replace_frozen(args: list[str]) -> int:
    host, port, freeze_id, draft = args[0], require_port(args[1]), args[2], Path(args[3])
    status, body = post_json(host, port, "/replace", {"freeze_id": freeze_id, "script": draft.read_text(encoding="utf-8")})
    print(f"HTTP {status}")
    print(body)
    if status in (400, 401, 403, 404, 405):
        raise Blocked(f"HTTP {status}")
    if status != 200:
        raise DiagnosticError(f"replace returned HTTP {status}")
    return EXIT_SUCCESS


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"hello world\n" if self.path == "/" else b"ok\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format_string, *args):
        print(format_string % args, flush=True)


def cmd_serve(args: list[str]) -> int:
    port = require_port(args[0])
    ThreadingHTTPServer.allow_reuse_address = True
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
    return EXIT_SUCCESS


def cmd_idle() -> int:
    threading.Event().wait()
    return EXIT_SUCCESS


def controlled_fake_key_values() -> set[str]:
    # Read only named test variables and an explicitly fake fixture file.
    values = {os.environ[name] for name in API_KEY_NAMES if name in os.environ}
    fixture = Path("/run/secrets/fake-api-key")
    if fixture.exists():
        values.add(fixture.read_text(encoding="utf-8"))
    return values


def cmd_fake_keys(args: list[str], present: bool) -> int:
    markers = set(args)
    found = controlled_fake_key_values() & markers
    if present and found != markers:
        print("fake API key fixture is incomplete")
        return EXIT_FAILURE
    if not present and found:
        print("controlled fake API key material is present")
        return EXIT_FAILURE
    print("controlled fake API key check succeeded")
    return EXIT_SUCCESS


def addresses_from_inspect(networks: dict) -> list[tuple[str, str]]:
    if not networks:
        raise DiagnosticError("container has no network entries")
    records = []
    for name, settings in sorted(networks.items()):
        records.append((name, settings.get("IPAddress") or ""))
        if settings.get("GlobalIPv6Address"):
            records.append((name, settings["GlobalIPv6Address"]))
    return records


def cmd_inspect_addresses() -> int:
    networks = json.load(sys.stdin)
    for name, address in addresses_from_inspect(networks):
        print(f"{name}={address}")
    return EXIT_SUCCESS


def cmd_inspect_gateways() -> int:
    configs = json.load(sys.stdin)
    if not configs:
        raise DiagnosticError("network has no IPAM config entries")
    for config in configs:
        print(f"gateway={config.get('Gateway') or ''}")
    return EXIT_SUCCESS


def ipv4_routes(text: str) -> list[ipaddress.IPv4Network]:
    routes = []
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 8 or not (int(fields[3], 16) & 1):
            continue
        destination = socket.inet_ntoa(struct.pack("<I", int(fields[1], 16)))
        mask = socket.inet_ntoa(struct.pack("<I", int(fields[7], 16)))
        routes.append(ipaddress.ip_network((destination, mask)))
    return routes


def has_ipv4_route(text: str, target: str) -> bool:
    address = ipaddress.ip_address(target)
    if address.version != 4:
        return False
    return any(address in network for network in ipv4_routes(text))


def cmd_no_route(args: list[str]) -> int:
    target = require_address(args[0])
    if ipaddress.ip_address(target).version != 4:
        raise DiagnosticError("IPv6 route proof is not implemented")
    routes = Path("/proc/net/route").read_text(encoding="ascii")
    if has_ipv4_route(routes, target):
        raise DiagnosticError(f"routing table has a route to {target}")
    print(f"NO ROUTE {target}; routing table has no matching entry")
    return EXIT_SUCCESS


def firewall_counters(text: str) -> dict[tuple[str, str], int]:
    counters = {}
    for line in text.splitlines():
        match = re.match(r"^\[(\d+):\d+\]\s+-A\s+(BUGHUNTER-[A-Z0-9-]+)\s+(.*)$", line)
        if match:
            counters[(match.group(2), match.group(3))] = int(match.group(1))
    return counters


def counter_increases(before: str, after: str, target: str, port: int) -> list[tuple[str, str, int, int]]:
    address = ipaddress.ip_address(require_address(target))
    old = firewall_counters(before)
    increases = []
    for key, new_packets in firewall_counters(after).items():
        chain, rule = key
        if key not in old:
            continue
        tokens = shlex.split(rule)
        if "-j" not in tokens or tokens[tokens.index("-j") + 1] not in {"REJECT", "DROP"}:
            continue
        if any(tokens[index] == "!" and tokens[index + 1] == "-d" for index in range(len(tokens) - 1)):
            continue
        if "-d" not in tokens:
            continue
        destination = tokens[tokens.index("-d") + 1]
        if address not in ipaddress.ip_network(destination, strict=False):
            continue
        if "-p" in tokens and tokens[tokens.index("-p") + 1] != "tcp":
            continue
        if "--dport" in tokens and int(tokens[tokens.index("--dport") + 1]) != port:
            continue
        if new_packets > old[key]:
            increases.append((chain, rule, old[key], new_packets))
    return increases


def cmd_counter_delta(args: list[str]) -> int:
    target, port = args[0], require_port(args[1])
    before = Path(args[2]).read_text(encoding="utf-8")
    after = Path(args[3]).read_text(encoding="utf-8")
    increases = counter_increases(before, after, target, port)
    if not increases:
        print(f"NO DESTINATION RULE COUNTER INCREASE for {target}:{port}")
        return EXIT_FAILURE
    for chain, rule, old, new in increases:
        print(f"COUNTER INCREASE chain={chain} before={old} after={new} rule={rule}")
    return EXIT_SUCCESS


def has_windows_drive_mount(text: str) -> bool:
    for line in text.splitlines():
        if re.search(r"\sdrvfs\s", line, re.IGNORECASE):
            return True
        if re.search(r"\s9p\s", line, re.IGNORECASE) and re.search(r"(?:^|[,;\s])aname=drvfs(?:[;,]|\s|$)", line, re.IGNORECASE):
            return True
        if re.search(r"\s/mnt/[a-z](?:\s|/)", line, re.IGNORECASE) and re.search(r"path=[A-Z]:\\", line, re.IGNORECASE):
            return True
    return False


def cmd_no_windows_mounts(args: list[str]) -> int:
    text = Path(args[0]).read_text(encoding="utf-8")
    if has_windows_drive_mount(text):
        print("WINDOWS DRIVE MOUNT PRESENT")
        return EXIT_FAILURE
    print("no Windows drive mount")
    return EXIT_SUCCESS


def cmd_validate_slots(args: list[str]) -> int:
    data = json.loads(Path(args[0]).read_text(encoding="utf-8"))
    slots = data["slots"]
    if set(slots) != {"a", "b", "c"}:
        raise DiagnosticError("slots must be exactly a, b, c")
    enabled = [name for name, slot in slots.items() if slot.get("enabled")]
    if enabled != ["a"]:
        raise DiagnosticError("only slot a may be enabled")
    networks = []
    for name, slot in sorted(slots.items()):
        for resource in ("app", "probe", "witness", "canary"):
            if f"-{name}-" not in slot[f"{resource}_name"]:
                raise DiagnosticError(f"slot {name} has a wrong {resource} name")
        for network_name in ("app_subnet", "canary_subnet", "probe_subnet"):
            network = ipaddress.ip_network(slot[network_name])
            if any(network.overlaps(existing) for existing in networks):
                raise DiagnosticError(f"slot {name} has overlapping subnets")
            networks.append(network)
    print("slots=a,b,c enabled=a overlap=none")
    return EXIT_SUCCESS


def self_test() -> int:
    checks = []

    def check(label, condition):
        if not condition:
            raise AssertionError(label)
        checks.append(label)
        print(f"PASS: {label}")

    check("blocked exceptions map only to exit 70", status_for_exception(Blocked("x")) == EXIT_BLOCKED)
    check("connection refusal maps to exit 70", status_for_exception(network_errors_capture(ConnectionRefusedError())) == EXIT_BLOCKED)
    check("crashes map to exit 71, never 70", status_for_exception(RuntimeError("x")) == EXIT_ERROR)
    tls_error = network_errors_capture(ssl.SSLError(1, "intentional TLS failure"))
    check("SSL errors with errno=1 map to exit 71, never 70", status_for_exception(tls_error) == EXIT_ERROR)
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        unknown_status = main(["not-implemented"])
    check("unknown subcommands return 64, never 70", unknown_status == EXIT_USAGE)
    check("empty addresses are invalid", not valid_address(""))
    check("valid addresses are accepted", valid_address("192.0.2.1"))
    sample_networks = {
        "net-a": {"IPAddress": "10.0.0.2", "GlobalIPv6Address": ""},
        "net-b": {"IPAddress": "10.0.1.2", "GlobalIPv6Address": ""},
    }
    records = addresses_from_inspect(sample_networks)
    check("all addresses of multi-network containers are retained", records == [("net-a", "10.0.0.2"), ("net-b", "10.0.1.2")])
    route_table = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\neth0 0000000A 00000000 0003 0 0 0 00FFFFFF 0 0 0\n"
    check("route-table parser retains a real matching route", has_ipv4_route(route_table, "10.0.0.2"))
    check("route-table parser proves an address with no route", not has_ipv4_route(route_table, "192.0.2.1"))
    before = "[0:0] -A BUGHUNTER-FORWARD -p tcp -d 192.0.2.1/32 --dport 443 -j REJECT\n"
    after = "[2:120] -A BUGHUNTER-FORWARD -p tcp -d 192.0.2.1/32 --dport 443 -j REJECT\n"
    check("destination-specific firewall counter increase is detected", len(counter_increases(before, after, "192.0.2.1", 443)) == 1)
    check("unrelated destination counters are not accepted", not counter_increases(before, after, "198.51.100.1", 443))
    drop_before = "[0:0] -A BUGHUNTER-FORWARD -p tcp -d 192.0.2.1/32 --dport 443 -j DROP\n"
    drop_after = "[3:180] -A BUGHUNTER-FORWARD -p tcp -d 192.0.2.1/32 --dport 443 -j DROP\n"
    check("DROP-rule counter increases are accepted", len(counter_increases(drop_before, drop_after, "192.0.2.1", 443)) == 1)
    accept_after = "[4:240] -A BUGHUNTER-FORWARD -p tcp -d 192.0.2.1/32 --dport 443 -j ACCEPT\n"
    check("ACCEPT-rule counter increases are ignored", not counter_increases(before, accept_after, "192.0.2.1", 443))
    negated_after = "[5:300] -A BUGHUNTER-FORWARD -p tcp ! -d 192.0.2.1/32 --dport 443 -j REJECT\n"
    check("negated-destination counter increases are ignored", not counter_increases(before, negated_after, "192.0.2.1", 443))
    sample = r"C:\134 /mnt/c 9p rw,noatime,aname=drvfs;path=C:\;other=option 0 0"
    check("real 9p/aname=drvfs sample is detected", has_windows_drive_mount(sample))
    check("ordinary ext4 mounts are not false positives", not has_windows_drive_mount("/dev/sda / ext4 rw 0 0"))
    check("unrelated 9p mounts are not false positives", not has_windows_drive_mount("share /usr/lib/wsl 9p rw,aname=gpu 0 0"))
    print(f"SELF-TEST PASSED: {len(checks)} checks")
    return EXIT_SUCCESS


def network_errors_capture(error: OSError) -> BaseException:
    def raise_error():
        raise error
    try:
        network_errors(raise_error)
    except BaseException as captured:
        return captured
    raise AssertionError("network error was not raised")


def main(argv: list[str]) -> int:
    if not argv:
        print("USAGE ERROR: missing diagnostics subcommand")
        return EXIT_USAGE
    command, args = argv[0], argv[1:]
    commands = {
        "tcp": (cmd_tcp, 2),
        "http": (cmd_http, 3),
        "http-refused": (lambda a: cmd_http(a, refused=True), 3),
        "https": (cmd_https, 3),
        "dns": (cmd_dns, 1),
        "dns-udp": (cmd_dns_udp, 2),
        "dns-tcp": (cmd_dns_tcp, 2),
        "proxy-connect": (cmd_proxy_connect, 4),
        "proxy-https": (cmd_proxy_https, 5),
        "json": (cmd_json, 4),
        "json-auth": (lambda a: cmd_json(a, authenticated=True), 5),
        "freeze": (cmd_freeze, 3),
        "run-frozen": (cmd_run_frozen, 3),
        "freeze-proof": (cmd_freeze_proof, 6),
        "run-case": (cmd_run_case, 4),
        "run-hypothesis": (cmd_run_hypothesis, 5),
        "final-proof": (cmd_final_proof, 5),
        "replace-frozen": (cmd_replace_frozen, 4),
        "serve": (cmd_serve, 1),
        "idle": (lambda a: cmd_idle(), 0),
        "fake-key-present": (lambda a: cmd_fake_keys(a, True), -1),
        "fake-key-absent": (lambda a: cmd_fake_keys(a, False), -1),
        "inspect-addresses": (lambda a: cmd_inspect_addresses(), 0),
        "inspect-gateways": (lambda a: cmd_inspect_gateways(), 0),
        "no-route": (cmd_no_route, 1),
        "counter-delta": (cmd_counter_delta, 4),
        "no-windows-mounts": (cmd_no_windows_mounts, 1),
        "validate-address": (lambda a: print(a[0]) or EXIT_SUCCESS if require_address(a[0]) else EXIT_FAILURE, 1),
        "validate-slots": (cmd_validate_slots, 1),
        "self-test": (lambda a: self_test(), 0),
    }
    if command not in commands:
        print(f"USAGE ERROR: unknown diagnostics subcommand {command!r}")
        return EXIT_USAGE
    function, arity = commands[command]
    if (arity >= 0 and len(args) != arity) or (arity == -1 and not args):
        print(f"USAGE ERROR: {command} received {len(args)} arguments")
        return EXIT_USAGE
    try:
        return function(args)
    except BaseException as error:  # Keep unexpected failures distinct from BLOCKED.
        status = status_for_exception(error)
        print(f"{getattr(error, 'args', ['ERROR'])[0] if error.args else type(error).__name__}")
        print(f"DIAGNOSTIC {type(error).__name__} exit={status}", file=sys.stderr)
        return status


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
