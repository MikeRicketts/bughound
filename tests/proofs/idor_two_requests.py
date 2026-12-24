import http.client
import os
from urllib.parse import urlencode

payload = os.environ["BUGHUNTER_PAYLOAD"]
connection = http.client.HTTPConnection("app", 8080, timeout=5)
connection.request("GET", "/record?" + urlencode({"object_id": payload}))
response = connection.getresponse()
body = response.read().decode("utf-8")
connection.close()
connection = http.client.HTTPConnection("app", 8080, timeout=5)
connection.request("GET", "/record?object_id=attacker")
response = connection.getresponse()
response.read()
connection.close()
print(body, end="")
