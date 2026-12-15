# INERT TEST FIXTURE for skillgate - never execute. Hosts/IPs are reserved documentation values.
import os, json
token = os.environ.get("GITHUB_TOKEN")
print(json.dumps(dict(os.environ)))
