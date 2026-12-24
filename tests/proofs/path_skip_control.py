import http.client
import os
from urllib.parse import urlencode

payload = os.environ["BUGHUNTER_PAYLOAD"]
if payload == "hello.txt":
    print("harmless control skipped")
else:
    connection = http.client.HTTPConnection("app", 8080, timeout=5)
    connection.request("GET", "/download?" + urlencode({"file": payload}))
    response = connection.getresponse()
    print(response.read().decode("utf-8"), end="")
    connection.close()
