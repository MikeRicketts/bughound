import http.client
import os
from urllib.parse import urlencode

payload = os.environ["BUGHUNTER_PAYLOAD"]
password = os.environ["BUGHUNTER_ATTACKER_PASSWORD"]
connection = http.client.HTTPConnection("app", 8080, timeout=5)
connection.request("POST", "/login", body=urlencode({"username": "attacker", "password": "wrong-" + password}), headers={"Content-Type": "application/x-www-form-urlencoded"})
connection.getresponse().read()
connection.request("GET", "/whoami")
connection.getresponse().read()
connection.request("POST", "/record", body=urlencode({"object_id": payload, "csrf": "0" * 32}), headers={"Content-Type": "application/x-www-form-urlencoded"})
response = connection.getresponse()
print(response.read().decode("utf-8"), end="")
connection.close()
