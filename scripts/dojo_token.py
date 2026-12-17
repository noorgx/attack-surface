"""Gets an API token for the lab DefectDojo admin and writes it to .env (DOJO_TOKEN)."""

import json
import pathlib
import urllib.request

env_path = pathlib.Path(".env")
env = dict(line.split("=", 1) for line in env_path.read_text().splitlines() if "=" in line and not line.startswith("#"))
req = urllib.request.Request("http://127.0.0.1:8080/api/v2/api-token-auth/", method="POST",
                             data=json.dumps({"username": "admin", "password": env["DD_ADMIN_PASSWORD"]}).encode(),
                             headers={"Content-Type": "application/json"})
token = json.load(urllib.request.urlopen(req, timeout=30))["token"]
lines = [l for l in env_path.read_text().splitlines() if not l.startswith("DOJO_TOKEN=")] + [f"DOJO_TOKEN={token}"]
env_path.write_text("\n".join(lines) + "\n")
print("DOJO_TOKEN written to .env")
