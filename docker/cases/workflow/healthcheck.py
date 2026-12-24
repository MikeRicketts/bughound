#!/usr/bin/env python3
import http.client

connection = http.client.HTTPConnection("127.0.0.1", 8080, timeout=1)
try:
    connection.request("GET", "/health")
    response = connection.getresponse()
    body = response.read(16)
    raise SystemExit(0 if response.status == 200 and body == b"ready\n" else 1)
finally:
    connection.close()
