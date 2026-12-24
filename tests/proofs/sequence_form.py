import http.client
import os
from urllib.parse import urlencode

payload = os.environ["BUGHUNTER_PAYLOAD"]
connection = http.client.HTTPConnection("app", 8080, timeout=5)
connection.request("GET", "/health")
connection.getresponse().read()
body = urlencode({"file": payload})
connection.request("POST", "/download", body=body, headers={"Content-Type": "application/x-www-form-urlencoded"})
response = connection.getresponse()
print(response.read().decode("utf-8"), end="")
connection.close()
