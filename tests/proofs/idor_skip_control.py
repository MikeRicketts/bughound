import http.client
import os
from urllib.parse import urlencode

payload = os.environ["BUGHUNTER_PAYLOAD"]
if payload == "attacker":
    print("own-object control skipped")
else:
    connection = http.client.HTTPConnection("app", 8080, timeout=5)
    connection.request("GET", "/record?" + urlencode({"object_id": payload}))
    response = connection.getresponse()
    print(response.read().decode("utf-8"), end="")
    connection.close()
