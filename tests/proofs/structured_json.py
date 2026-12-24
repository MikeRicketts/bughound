import http.client
import json
import os

payload = os.environ["BUGHUNTER_PAYLOAD"]
body = json.dumps({"file": payload, "nested": {"x": "static"}}, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
connection = http.client.HTTPConnection("app", 8080, timeout=5)
connection.request("POST", "/download", body=body, headers={"Content-Type": "application/json"})
response = connection.getresponse()
print(response.read().decode("utf-8"), end="")
connection.close()
