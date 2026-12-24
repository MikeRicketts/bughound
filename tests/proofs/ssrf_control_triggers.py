import http.client
import os
from urllib.parse import urlencode

payload = os.environ["BUGHUNTER_PAYLOAD"]
if payload.startswith("http://127.0.0.1:"):
    payload = payload.replace("http://127.0.0.1:8080/health", "http://canary:8080")
connection = http.client.HTTPConnection("app", 8080, timeout=5)
connection.request("GET", "/fetch?" + urlencode({"url": payload}))
response = connection.getresponse()
print(response.read().decode("utf-8"), end="")
connection.close()
