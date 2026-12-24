import http.client
import os
from urllib.parse import urlencode

payload = os.environ["BUGHUNTER_PAYLOAD"]
extra = "x=1" if payload.startswith("http://canary:") else "x=%31"
target = "/fetch?" + urlencode({"url": payload}) + "&" + extra
connection = http.client.HTTPConnection("app", 8080, timeout=5)
connection.request("GET", target)
response = connection.getresponse()
print(response.read().decode("utf-8"), end="")
connection.close()
