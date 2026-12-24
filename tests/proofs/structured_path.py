import http.client
import os
from urllib.parse import quote

payload = os.environ["BUGHUNTER_PAYLOAD"]
connection = http.client.HTTPConnection("app", 8080, timeout=5)
connection.request("GET", "/download-path/" + quote(payload, safe=""))
response = connection.getresponse()
print(response.read().decode("utf-8"), end="")
connection.close()
