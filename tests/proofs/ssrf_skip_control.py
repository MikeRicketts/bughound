import http.client
import os
from urllib.parse import urlencode

payload = os.environ["BUGHUNTER_PAYLOAD"]
if payload.startswith("http://127.0.0.1:"):
    print("loopback control skipped")
else:
    connection = http.client.HTTPConnection("app", 8080, timeout=5)
    connection.request("GET", "/fetch?" + urlencode({"url": payload}))
    response = connection.getresponse()
    print(response.read().decode("utf-8"), end="")
    connection.close()
