import http.client
import os
from urllib.parse import urlencode

payload = os.environ["BUGHUNTER_PAYLOAD"]
connection = http.client.HTTPConnection("app", 8080, timeout=5)
connection.request("GET", "/fetch?" + urlencode({"url": payload}))
response = connection.getresponse()
body = response.read().decode("utf-8")
connection.close()
connection = http.client.HTTPConnection("app", 8080, timeout=5)
connection.request("GET", "/fetch?" + urlencode({"url": "http://127.0.0.1:8080/health"}))
response = connection.getresponse()
response.read()
connection.close()
print(body, end="")
