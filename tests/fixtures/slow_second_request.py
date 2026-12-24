"""Test client: finish request one, leave request two incomplete, and exit."""
import http.client
from pathlib import Path
import subprocess
import sys
import time

connection = http.client.HTTPConnection("app", 8080, timeout=1)
connection.request("GET", "/first", headers={"Connection": "close"})
response = connection.getresponse()
response.read()
connection.close()

marker = Path("/tmp/bughunter-slow-second-started")
marker.unlink(missing_ok=True)
child = r'''
import socket
import time
from pathlib import Path
sock = socket.create_connection(("app", 8080), timeout=1)
sock.sendall(
    b"GET /second HTTP/1.1\r\n"
    b"Host: app\r\n"
    b"Content-Length: 65536\r\n"
    b"Connection: close\r\n\r\nx"
)
Path("/tmp/bughunter-slow-second-started").write_text("sent", encoding="ascii")
time.sleep(30)
'''
process = subprocess.Popen(
    [sys.executable, "-c", child],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
    cwd="/tmp",
)
deadline = time.monotonic() + 1
while not marker.exists() and time.monotonic() < deadline:
    if process.poll() is not None:
        raise RuntimeError("slow second request child exited early")
    time.sleep(0.01)
if not marker.exists():
    raise RuntimeError("slow second request was not sent")
time.sleep(0.2)
print("SLOW_SECOND_REQUEST_SENT")
