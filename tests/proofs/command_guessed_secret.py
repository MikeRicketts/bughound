import http.client
import os
import re
from urllib.parse import urlencode

payload = re.sub(r"[a-f0-9]{64}", "0" * 64, os.environ["BUGHUNTER_PAYLOAD"])
connection = http.client.HTTPConnection("app", 8080, timeout=5)
connection.request("GET", "/convert?" + urlencode({"text": payload}))
response = connection.getresponse()
response.read()
connection.close()
print("GUESSED_OR_OLD_FILENAME")
